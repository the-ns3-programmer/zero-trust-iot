#include "zt-certificate-header.h"
#include <ns3/log.h>
#include <stdexcept>

namespace ns3
{
NS_LOG_COMPONENT_DEFINE("ZtCertificateHeader");
NS_OBJECT_ENSURE_REGISTERED(ZtCertificateHeader);

ZtCertificateHeader::ZtCertificateHeader() : m_type(CERT_X509) {}

TypeId
ZtCertificateHeader::GetTypeId()
{
    static TypeId tid = TypeId("ns3::ZtCertificateHeader")
        .SetParent<Header>()
        .SetGroupName("Network")
        .AddConstructor<ZtCertificateHeader>();
    return tid;
}

TypeId
ZtCertificateHeader::GetInstanceTypeId() const
{
    return GetTypeId();
}

void
ZtCertificateHeader::SetCertificate(ZtCertType type,
                                    const std::string& encoded)
{
    if (type < CERT_X509 || type > CERT_RSA || encoded.size() > 65535)
        throw std::invalid_argument("Invalid certificate type or payload size");
    m_type = static_cast<uint8_t>(type);
    m_encoded = encoded;
}

ZtCertType
ZtCertificateHeader::GetCertificateType() const
{
    return static_cast<ZtCertType>(m_type);
}

const std::string&
ZtCertificateHeader::GetEncodedCertificate() const
{
    return m_encoded;
}

uint32_t
ZtCertificateHeader::GetSerializedSize() const
{
    return 3 + static_cast<uint32_t>(m_encoded.size());
}

void
ZtCertificateHeader::Serialize(Buffer::Iterator start) const
{
    start.WriteU8(m_type);
    start.WriteHtonU16(static_cast<uint16_t>(m_encoded.size()));
    for (unsigned char byte : m_encoded) start.WriteU8(byte);
}

uint32_t
ZtCertificateHeader::Deserialize(Buffer::Iterator start)
{
    m_type = start.ReadU8();
    uint16_t length = start.ReadNtohU16();
    m_encoded.clear();

    if (m_type > CERT_RSA)
    {
        m_type = CERT_X509;
        return 3;
    }

    m_encoded.reserve(length);
    for (uint16_t i = 0; i < length; ++i)
        m_encoded.push_back(static_cast<char>(start.ReadU8()));
    return 3 + length;
}

void
ZtCertificateHeader::Print(std::ostream& os) const
{
    os << "certificateType=" << static_cast<unsigned int>(m_type)
       << ", payloadBytes=" << m_encoded.size();
}
} // namespace ns3
