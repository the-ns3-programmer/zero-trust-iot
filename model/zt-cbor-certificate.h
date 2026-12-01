#ifndef ZT_CBOR_CERTIFICATE_H
#define ZT_CBOR_CERTIFICATE_H

#include <openssl/evp.h>
#include <string>
#include <ctime>
#include <cstdint>

namespace ns3
{

class ZtCborCertificate
{
public:
    ZtCborCertificate();
    ~ZtCborCertificate();

    ZtCborCertificate(const ZtCborCertificate&) = delete;
    ZtCborCertificate& operator=(const ZtCborCertificate&) = delete;

    // Real cryptographic CBOR certificate operations.
    std::string IssueCertificate(uint32_t nodeId,
                                 const std::string& role,
                                 time_t expiry);

    bool VerifyCertificate(const std::string& encoded);

    std::string ExportIdentity(const std::string& encoded);

    // Existing CBOR encoding/decoding functions.
    static std::string Encode(uint32_t nodeId,
                              const std::string& role,
                              time_t expiry,
                              const std::string& signature);

    static std::string EncodeFromCertificate(const std::string& certificate);

    static std::string DecodeToCertificate(const std::string& encoded);

    static bool Decode(const std::string& encoded,
                       uint32_t& nodeId,
                       std::string& role,
                       time_t& expiry,
                       std::string& signature);

    static uint32_t GetEncodedSize(uint32_t nodeId,
                                   const std::string& role,
                                   const std::string& signature);

    static uint32_t GetEncodedSize(uint32_t nodeId,
                                   const std::string& role,
                                   time_t expiry,
                                   const std::string& signature);

private:
    EVP_PKEY* m_privateKey;
};

} // namespace ns3

#endif
