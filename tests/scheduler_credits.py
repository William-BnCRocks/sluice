"""Replay identical arrivals against three bounded forwarding-buffer policies.

Run with python3 tests/scheduler_credits.py. This is a discrete-event model,
not a server benchmark. All policies use the same FIFO descriptors, upstream
limits and page sizes. Only the allocation policy changes. Credits assume a
paused client can retain a request until dispatch. Report that outstanding
payload separately because keeping it in Sluice could erase the memory gain.

The small model and equal static partitions assume compactable pages. The
slab model uses first-fit contiguous runs, private slab first, without
compaction for both shared and credit scheduling. Peak measures live pages,
not reserved space, RSS, downstream buffers, descriptors or H2 scratch.
"""
from collections import Counter, defaultdict, deque
from typing import NamedTuple
import random


LANES, LINKS = 8, 16
SLAB_PAGES = 128
MODES = ("partition", "shared", "credits")


class Geometry(NamedTuple):
    label: str
    slots: int
    page_bytes: int
    pages: int
    shared_slabs: int

    @property
    def max_pages(self):
        return 20480 // self.page_bytes


SMALL = Geometry("compact", 64, 4096, 256, 0)
SLABS = Geometry("slabs", 512, 512, (LANES + 21) * SLAB_PAGES, 21)


class Request(NamedTuple):
    lane: int
    arrival: int
    pages: int
    service: int
    deadline: int
    cancel: int = -1


class Pool:
    def __init__(self, mode, geometry):
        self.mode = mode
        self.geometry = geometry
        self.held = [0] * LANES
        self.free = geometry.pages
        self.peak = 0
        self.used = [0] * (LANES + geometry.shared_slabs)
        self.runs = {}

    def place(self, key, req):
        mask = (1 << req.pages) - 1
        for slab in (req.lane, *range(LANES, len(self.used))):
            start = 0
            if slab == req.lane:
                stride = self.geometry.max_pages
                window = (1 << stride) - 1
                start = next((i for i in range(0, SLAB_PAGES - stride + 1, stride)
                              if not self.used[slab] & (window << i)), 0)
            while start + req.pages <= SLAB_PAGES:
                run = mask << start
                blocked = self.used[slab] & run
                if not blocked:
                    self.used[slab] |= run
                    self.runs[key] = slab, run
                    return True
                start = blocked.bit_length()
        return False

    def acquire(self, key, req):
        if self.mode == "partition":
            if self.held[req.lane] + req.pages > self.geometry.pages // LANES:
                return False
        elif self.geometry.shared_slabs:
            if not self.place(key, req):
                return False
        else:
            protected = sum(max(0, self.geometry.max_pages - n) for i, n in enumerate(self.held)
                            if i != req.lane)
            if self.free - req.pages < protected:
                return False
        self.free -= req.pages
        self.held[req.lane] += req.pages
        self.peak = max(self.peak, self.geometry.pages - self.free)
        return True

    def release(self, key, req):
        if self.geometry.shared_slabs and self.mode != "partition":
            slab, run = self.runs.pop(key)
            assert self.used[slab] & run == run and run.bit_count() == req.pages
            self.used[slab] ^= run
        self.held[req.lane] -= req.pages
        self.free += req.pages


def replay(geometry, mode, arrivals, revocations):
    pool = Pool(mode, geometry)
    waiting = [deque() for _ in range(LANES)]
    active = [{} for _ in range(LANES)]
    result = Counter()
    completed = [0] * LANES
    deferred_peak = max_wait = offered = 0
    final_arrival = max(arrivals)
    last = max(req.deadline for batch in arrivals.values() for req in batch)

    for now in range(last + 1):
        def terminal(req):
            # A revocation fences existing work before a simultaneous completion.
            if (now, req.lane) in revocations:
                return "revoked"
            if now == req.cancel:
                return "canceled"
            if now >= req.deadline:
                return "expired"

        for i, queue in enumerate(waiting):
            for key, (req, end) in list(active[i].items()):
                reason = terminal(req)
                if reason or end == now:
                    del active[i][key]
                    pool.release(key, req)
                    result[reason or "done"] += 1
                    if not reason:
                        completed[i] += 1
            for _ in range(len(queue)):
                key, req = queue.popleft()
                reason = terminal(req)
                if not reason:
                    queue.append((key, req))
                else:
                    result[reason] += 1
                    if mode != "credits":
                        pool.release(key, req)

        for req in arrivals.get(now, ()):
            offered += 1
            i = req.lane
            if len(waiting[i]) + len(active[i]) == geometry.slots:
                result["full"] += 1
            elif mode != "credits" and not pool.acquire(offered, req):
                result["full"] += 1
            else:
                waiting[i].append((offered, req))

        # One dispatch per lane per round. Never hold a link while waiting
        # for pages. Rotate the first lane even when all links are occupied.
        for _ in range(LINKS):
            progress = False
            for offset in range(LANES):
                i = (now + offset) % LANES
                if not waiting[i] or len(active[i]) == LINKS:
                    continue
                key, req = waiting[i][0]
                if mode == "credits" and not pool.acquire(key, req):
                    continue
                waiting[i].popleft()
                active[i][key] = req, now + req.service
                max_wait = max(max_wait, now - req.arrival)
                progress = True
            if not progress:
                break

        deferred = outstanding = 0
        for i, queue in enumerate(waiting):
            assert len(active[i]) <= LINKS and len(active[i]) + len(queue) <= geometry.slots
            # The protected floor must let a completely idle lane start.
            assert not queue or active[i]
            queued = sum(req.pages for _, req in queue)
            owned = sum(req.pages for req, _ in active[i].values())
            if mode == "credits":
                deferred += queued
            else:
                owned += queued
            assert pool.held[i] == owned
            outstanding += len(queue) + len(active[i])
        assert sum(pool.held) + pool.free == geometry.pages and pool.free >= 0
        if geometry.shared_slabs and mode != "partition":
            assert sum(mask.bit_count() for mask in pool.used) == sum(pool.held)
        assert sum(result.values()) + outstanding == offered
        deferred_peak = max(deferred_peak, deferred)
        if not outstanding and now >= final_arrival:
            break
    assert pool.free == geometry.pages and sum(result.values()) == offered and not pool.runs
    return result, completed, pool.peak, deferred_peak, max_wait


def workload(geometry, name, seed):
    rng = random.Random(seed)
    arrivals = defaultdict(list)
    revocations = set()
    for now in range(256):
        if name == "hot":
            lanes = [0] * 64 if now % 16 == 0 else []
        elif name == "slow":
            lanes = [0] * 8 + list(range(1, LANES))
        elif name == "mixed":
            lanes = [rng.randrange(LANES) for _ in range(64)]
        else:
            lanes = [rng.randrange(LANES) for _ in range(32)]
            if now % 13 == 0:
                revocations.add((now, rng.randrange(LANES)))
        for lane in lanes:
            size = rng.choice([4096, 4096, 4096, 8192, 20480])
            if name == "mixed":
                size = rng.choice([512, 1536, 8704, 15872, 19456, 20480])
            pages = (size + geometry.page_bytes - 1) // geometry.page_bytes
            service = 32 if name == "slow" and lane == 0 else 3
            deadline, cancel = now + 128, -1
            if name == "churn":
                service = rng.randint(1, 20)
                deadline = now + rng.randint(4, 48)
                if rng.randrange(5) == 0:
                    cancel = now + rng.randint(1, 12)
            arrivals[now].append(Request(lane, now, pages, service, deadline, cancel))
    return arrivals, revocations


def compare(geometry):
    for mode in MODES:
        # A single tick races completion, cancellation, expiry and revocation.
        # The new publication must be able to reuse every link immediately.
        race = {0: [Request(0, 0, 1, 1, 1, 1)] * (LINKS + 1),
                1: [Request(0, 1, 1, 1, 3)] * LINKS}
        counts, _, _, _, wait = replay(geometry, mode, race, {(1, 0)})
        assert counts == Counter(revoked=LINKS + 1, done=LINKS) and wait == 0

        # Adversarial FIFO: maximum-size work in every lane. Even under
        # contention each lane must clear a finite backlog without expiry.
        burst = [Request(i, 0, geometry.max_pages, 1, geometry.slots + 1)
                 for i in range(LANES) for _ in range(geometry.slots)]
        counts, completed, _, _, wait = replay(geometry, mode, {0: burst}, set())
        assert min(completed) >= 1 and not counts["expired"] and wait < geometry.slots
        if mode == "credits":
            assert min(completed) == geometry.slots
    for name in ("hot", "slow", "churn", "mixed"):
        for mode in MODES:
            totals = Counter()
            peak = deferred = wait = 0
            sibling_misses = 0
            for seed in range(8):
                counts, completed, used, paused, delay = replay(geometry, mode, *workload(geometry, name, seed))
                if name == "slow":
                    # Three live requests fit in the protected windows even if
                    # a slow origin consumes every shared slab.
                    assert completed[1:] == [256] * (LANES - 1)
                    sibling_misses += 256 * (LANES - 1) - sum(completed[1:])
                if name == "churn":
                    assert all(counts[k] for k in ("expired", "canceled", "revoked"))
                totals.update(counts)
                peak, deferred, wait = max(peak, used), max(deferred, paused), max(wait, delay)
            print(geometry.label, name, mode,
                  *(totals[k] for k in ("done", "full", "expired", "canceled", "revoked")),
                  peak * geometry.page_bytes / 1024, deferred * geometry.page_bytes / 1024, wait,
                  sibling_misses if name == "slow" else "-")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    print("pool case policy done full expired canceled revoked peak_KiB deferred_KiB max_wait_ticks sibling_misses")
    for config in (SMALL, SLABS):
        compare(config)
