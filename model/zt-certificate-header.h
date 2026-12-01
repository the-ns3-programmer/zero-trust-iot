#ifndef ZT_CERTIFICATE_HEADER_H
#define ZT_CERTIFICATE_HEADER_H

#include "zt-certificate-format.h"
#include <ns3/header.h>
#include <string>

namespace ns3
{
/**
 * Packet header carrying a certificate-format identifier and opaque encoded
 * certificate bytes. Wire layout: 1-byte format, 2-byte network-order length,
 * followed by the certificate payload.
 */
class ZtCertificateHeader : public Header
{
public:
    ZtCertificateHeader();

    static TypeId GetTypeId();
    TypeId GetInstanceTypeId() const override;

    void SetCertificate(ZtCertType type, const std::string& encoded);
    ZtCertType GetCertificateType() const;
    const std::string& GetEncodedCertificate() const;

    uint32_t GetSerializedSize() const override;
    void Serialize(Buffer::Iterator start) const override;
    uint32_t Deserialize(Buffer::Iterator start) override;
    void Print(std::ostream& os) const override;

private:
    uint8_t m_type;
    std::string m_encoded;
};
} // namespace ns3
#endif
