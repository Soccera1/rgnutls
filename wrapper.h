#include <errno.h>
#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/dtls.h>
#include <gnutls/ocsp.h>
#include <gnutls/pkcs12.h>
#include <gnutls/pkcs7.h>
#include <gnutls/x509.h>

static const unsigned int RGNUTLS_HANDSHAKE_ANY = GNUTLS_HANDSHAKE_ANY;

#ifdef RGNUTLS_HPKE
#include <gnutls/hpke.h>
#endif

#ifdef RGNUTLS_PKCS11
#include <gnutls/pkcs11.h>
#endif
