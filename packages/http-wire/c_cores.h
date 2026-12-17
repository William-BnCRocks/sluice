#ifndef SLUICE_C_CORES_H
#define SLUICE_C_CORES_H

#ifdef SLUICE_ENABLE_TLS
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#endif

#ifdef SLUICE_ENABLE_H2
#define NGHTTP2_STATICLIB 1
#include <nghttp2/nghttp2.h>
#endif

#ifdef SLUICE_ENABLE_QUIC
#include <openssl/rand.h>
#define NGTCP2_STATICLIB 1
#define NGHTTP3_STATICLIB 1
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp3/nghttp3.h>
#endif

#endif
