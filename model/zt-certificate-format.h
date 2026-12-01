#ifndef ZT_CERTIFICATE_FORMAT_H
#define ZT_CERTIFICATE_FORMAT_H

#include "zt-certificate-strategy.h"

#include <memory>

namespace ns3
{

enum ZtCertType
{
    CERT_X509 = 0,
    CERT_CBOR_CWT = 1,
    CERT_ECQV = 2,
    CERT_RSA = 3
};

enum ZtCertificateScenario
{
    SCENARIO_ENTERPRISE = 0,
    SCENARIO_CONSTRAINED_IOT = 1,
    SCENARIO_EXPERIMENTAL = 2
};

class ZtCertificateFormat : public ZtCertificateStrategy
{
public:
    virtual ~ZtCertificateFormat() {}

    // Backward compatibility with existing scratch tests.
    std::string Issue(
        uint32_t nodeId,
        const std::string& role,
        time_t expiry)
    {
        return IssueCertificate(nodeId, role, expiry);
    }

    bool Verify(const std::string& certificate)
    {
        return VerifyCertificate(certificate);
    }
};

class ZtCertificateFactory
{
public:
    static std::unique_ptr<ZtCertificateFormat> Create(
        ZtCertType type);

    static ZtCertType SelectFormat(
        ZtCertificateScenario scenario);

    static std::unique_ptr<ZtCertificateFormat> CreateForScenario(
        ZtCertificateScenario scenario);
};

} // namespace ns3

#endif
