#ifndef ZT_CERTIFICATE_STRATEGY_H
#define ZT_CERTIFICATE_STRATEGY_H

#include <cstdint>
#include <ctime>
#include <string>

namespace ns3
{

class ZtCertificateStrategy
{
public:
    virtual ~ZtCertificateStrategy() {}

    virtual std::string IssueCertificate(
        uint32_t nodeId,
        const std::string& role,
        time_t expiry) = 0;

    virtual bool VerifyCertificate(
        const std::string& certificate) = 0;

    virtual std::string ExportIdentity(
        const std::string& certificate) = 0;
};

} // namespace ns3

#endif
