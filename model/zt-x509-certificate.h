#ifndef ZT_X509_CERTIFICATE_H
#define ZT_X509_CERTIFICATE_H

#include <openssl/evp.h>
#include <string>
#include <ctime>
#include <cstdint>

namespace ns3
{
/**
 * Real X.509 certificate issuer/verifier.
 *
 * A per-instance EC P-256 CA key is generated in the constructor. Certificates
 * issued by an instance can be verified by that same instance. Persisting or
 * distributing the CA key/certificate is a separate deployment concern.
 */
class ZtX509Certificate
{
public:
    ZtX509Certificate();
    ~ZtX509Certificate();

    ZtX509Certificate(const ZtX509Certificate&) = delete;
    ZtX509Certificate& operator=(const ZtX509Certificate&) = delete;

    std::string IssueCertificate(uint32_t nodeId,
                                 const std::string& role,
                                 time_t expiry);

    bool VerifyCertificate(const std::string& certificate);
    std::string ExportIdentity(const std::string& certificate);

private:
    EVP_PKEY* m_caPrivateKey;
};

} // namespace ns3
#endif
