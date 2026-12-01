#include "zt-cbor-certificate.h"
#include <iomanip>
#include <ns3/log.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <ctime>
#include <limits>
#include <sstream>
#include <vector>

namespace ns3
{
NS_LOG_COMPONENT_DEFINE("ZtCborCertificate");

namespace
{
// RFC 8949 CBOR major types used here:
// 0 = unsigned integer, 1 = negative integer,
// 3 = UTF-8 text string, 5 = map.
void AppendArgument(std::string& out, unsigned int major, uint64_t value)
{
    const unsigned char prefix = static_cast<unsigned char>(major << 5);

    if (value < 24)
    {
        out.push_back(static_cast<char>(prefix | value));
    }
    else if (value <= 0xff)
    {
        out.push_back(static_cast<char>(prefix | 24));
        out.push_back(static_cast<char>(value));
    }
    else if (value <= 0xffff)
    {
        out.push_back(static_cast<char>(prefix | 25));
        out.push_back(static_cast<char>((value >> 8) & 0xff));
        out.push_back(static_cast<char>(value & 0xff));
    }
    else if (value <= 0xffffffffULL)
    {
        out.push_back(static_cast<char>(prefix | 26));
        for (int shift = 24; shift >= 0; shift -= 8)
        {
            out.push_back(static_cast<char>((value >> shift) & 0xff));
        }
    }
    else
    {
        out.push_back(static_cast<char>(prefix | 27));
        for (int shift = 56; shift >= 0; shift -= 8)
        {
            out.push_back(static_cast<char>((value >> shift) & 0xff));
        }
    }
}

void AppendUnsigned(std::string& out, uint64_t value)
{
    AppendArgument(out, 0, value);
}

void AppendInteger(std::string& out, int64_t value)
{
    if (value >= 0)
    {
        AppendArgument(out, 0, static_cast<uint64_t>(value));
    }
    else
    {
        // CBOR negative integer N is represented as -1-N.
        AppendArgument(out, 1, static_cast<uint64_t>(-(value + 1)));
    }
}

void AppendText(std::string& out, const std::string& value)
{
    AppendArgument(out, 3, value.size());
    out.append(value);
}

class CborReader
{
public:
    explicit CborReader(const std::string& data) : m_data(data), m_pos(0) {}

    bool ReadHead(unsigned int& major, uint64_t& value)
    {
        if (m_pos >= m_data.size())
        {
            return false;
        }

        unsigned char initial =
            static_cast<unsigned char>(m_data[m_pos++]);

        major = initial >> 5;
        unsigned int additional = initial & 0x1f;

        if (additional < 24)
        {
            value = additional;
            return true;
        }

        unsigned int bytes = 0;
        if (additional == 24) bytes = 1;
        else if (additional == 25) bytes = 2;
        else if (additional == 26) bytes = 4;
        else if (additional == 27) bytes = 8;
        else return false; // Indefinite lengths and reserved values rejected.

        if (m_pos + bytes > m_data.size())
        {
            return false;
        }

        value = 0;
        for (unsigned int i = 0; i < bytes; ++i)
        {
            value = (value << 8) |
                static_cast<unsigned char>(m_data[m_pos++]);
        }

        // Reject non-shortest encodings.
        if ((bytes == 1 && value < 24) ||
            (bytes == 2 && value <= 0xff) ||
            (bytes == 4 && value <= 0xffff) ||
            (bytes == 8 && value <= 0xffffffffULL))
        {
            return false;
        }
        return true;
    }

    bool ReadText(std::string& value)
    {
        unsigned int major = 0;
        uint64_t length = 0;
        if (!ReadHead(major, length) || major != 3 ||
            length > m_data.size() - m_pos)
        {
            return false;
        }

        value.assign(m_data.data() + m_pos,
                     static_cast<size_t>(length));
        m_pos += static_cast<size_t>(length);
        return true;
    }

    bool ReadInteger(int64_t& value)
    {
        unsigned int major = 0;
        uint64_t argument = 0;
        if (!ReadHead(major, argument))
        {
            return false;
        }

        if (major == 0)
        {
            if (argument > static_cast<uint64_t>(
                    std::numeric_limits<int64_t>::max()))
            {
                return false;
            }
            value = static_cast<int64_t>(argument);
            return true;
        }

        if (major == 1)
        {
            if (argument > static_cast<uint64_t>(
                    std::numeric_limits<int64_t>::max()))
            {
                return false;
            }
            value = -1 - static_cast<int64_t>(argument);
            return true;
        }
        return false;
    }

    bool AtEnd() const { return m_pos == m_data.size(); }

private:
    const std::string& m_data;
    size_t m_pos;
};

bool ParseUnsigned(const std::string& text, uint32_t& value)
{
    try
    {
        size_t used = 0;
        unsigned long parsed = std::stoul(text, &used);
        if (used != text.size() || parsed > 0xffffffffUL)
        {
            return false;
        }
        value = static_cast<uint32_t>(parsed);
        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool ParseSignedTime(const std::string& text, time_t& value)
{
    try
    {
        size_t used = 0;
        long long parsed = std::stoll(text, &used);
        if (used != text.size())
        {
            return false;
        }
        value = static_cast<time_t>(parsed);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
std::string
ToHex(const unsigned char* data, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    std::string result;

    for (size_t i = 0; i < length; ++i)
    {
        result.push_back(digits[data[i] >> 4]);
        result.push_back(digits[data[i] & 0x0f]);
    }

    return result;
}

bool
FromHex(const std::string& hex, std::vector<unsigned char>& output)
{
    if (hex.empty() || hex.size() % 2 != 0)
    {
        return false;
    }

    output.clear();

    for (size_t i = 0; i < hex.size(); i += 2)
    {
        unsigned int value = 0;
        std::istringstream input(hex.substr(i, 2));
        input >> std::hex >> value;

        if (input.fail() || !input.eof() || value > 255)
        {
            return false;
        }

        output.push_back(static_cast<unsigned char>(value));
    }

    return true;
}
} // anonymous namespace

ZtCborCertificate::ZtCborCertificate()
    : m_privateKey(nullptr)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);

    if (!ctx)
    {
        return;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
            ctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(ctx, &m_privateKey) <= 0)
    {
        EVP_PKEY_free(m_privateKey);
        m_privateKey = nullptr;
    }

    EVP_PKEY_CTX_free(ctx);
}

ZtCborCertificate::~ZtCborCertificate()
{
    EVP_PKEY_free(m_privateKey);
}

std::string
ZtCborCertificate::IssueCertificate(uint32_t nodeId,
                                    const std::string& role,
                                    time_t expiry)
{
    if (!m_privateKey)
    {
        return "";
    }

    // Sign the identity fields, excluding the signature itself.
    std::string payload = Encode(nodeId, role, expiry, "");

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();

    if (!ctx)
    {
        return "";
    }

    size_t signatureLength = 0;

    bool success =
        EVP_DigestSignInit(ctx, nullptr, EVP_sha256(),
                           nullptr, m_privateKey) == 1 &&
        EVP_DigestSignUpdate(ctx, payload.data(), payload.size()) == 1 &&
        EVP_DigestSignFinal(ctx, nullptr, &signatureLength) == 1;

    std::vector<unsigned char> signature(signatureLength);

    if (success)
    {
        success = EVP_DigestSignFinal(
            ctx, signature.data(), &signatureLength) == 1;
    }

    EVP_MD_CTX_free(ctx);

    if (!success)
    {
        return "";
    }

    signature.resize(signatureLength);

    return Encode(nodeId, role, expiry,
                  ToHex(signature.data(), signature.size()));
}

bool
ZtCborCertificate::VerifyCertificate(const std::string& encoded)
{
    if (!m_privateKey)
    {
        return false;
    }

    uint32_t nodeId = 0;
    std::string role;
    std::string signatureHex;
    time_t expiry = 0;

    if (!Decode(encoded, nodeId, role, expiry, signatureHex))
    {
        return false;
    }

    // Reject expired certificates.
    if (expiry < std::time(nullptr))
    {
        return false;
    }

    std::vector<unsigned char> signature;

    if (!FromHex(signatureHex, signature))
    {
        return false;
    }

    std::string payload = Encode(nodeId, role, expiry, "");

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();

    if (!ctx)
    {
        return false;
    }

    bool valid =
        EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(),
                             nullptr, m_privateKey) == 1 &&
        EVP_DigestVerifyUpdate(ctx, payload.data(), payload.size()) == 1 &&
        EVP_DigestVerifyFinal(
            ctx, signature.data(), signature.size()) == 1;

    EVP_MD_CTX_free(ctx);

    return valid;
}

std::string
ZtCborCertificate::ExportIdentity(const std::string& encoded)
{
    if (!VerifyCertificate(encoded))
    {
        return "";
    }

    return DecodeToCertificate(encoded);
}

std::string
ZtCborCertificate::Encode(uint32_t nodeId,
                          const std::string& role,
                          time_t expiry,
                          const std::string& signature)
{
    std::string out;

    // Deterministic four-entry CBOR map:
    // {"id": nodeId, "role": role, "exp": expiry, "sig": signature}
    AppendArgument(out, 5, 4);

    AppendText(out, "id");
    AppendUnsigned(out, nodeId);

    AppendText(out, "role");
    AppendText(out, role);

    AppendText(out, "exp");
    AppendInteger(out, static_cast<int64_t>(expiry));

    AppendText(out, "sig");
    AppendText(out, signature);

    NS_LOG_INFO("ZT-CBOR: Encoded CBOR identity for node " << nodeId);
    return out;
}

std::string
ZtCborCertificate::EncodeFromCertificate(const std::string& certificate)
{
    uint32_t nodeId = 0;
    std::string role;
    std::string signature;
    time_t expiry = 0;
    bool hasId = false, hasRole = false, hasExpiry = false, hasSignature = false;

    std::istringstream input(certificate);
    std::string token;

    while (std::getline(input, token, '|'))
    {
        if (token.compare(0, 3, "ID:") == 0)
        {
            hasId = ParseUnsigned(token.substr(3), nodeId);
        }
        else if (token.compare(0, 5, "ROLE:") == 0)
        {
            role = token.substr(5);
            hasRole = true;
        }
        else if (token.compare(0, 4, "EXP:") == 0)
        {
            hasExpiry = ParseSignedTime(token.substr(4), expiry);
        }
        else if (token.compare(0, 4, "SIG:") == 0)
        {
            signature = token.substr(4);
            hasSignature = true;
        }
    }

    if (!hasId || !hasRole || !hasExpiry || !hasSignature)
    {
        return "";
    }

    return Encode(nodeId, role, expiry, signature);
}

bool
ZtCborCertificate::Decode(const std::string& encoded,
                          uint32_t& nodeId,
                          std::string& role,
                          time_t& expiry,
                          std::string& signature)
{
    CborReader reader(encoded);
    unsigned int major = 0;
    uint64_t mapSize = 0;

    if (!reader.ReadHead(major, mapSize) || major != 5 || mapSize != 4)
    {
        return false;
    }

    uint32_t parsedId = 0;
    std::string parsedRole, parsedSignature;
    time_t parsedExpiry = 0;
    bool hasId = false, hasRole = false, hasExpiry = false, hasSignature = false;

    for (uint64_t i = 0; i < mapSize; ++i)
    {
        std::string key;
        if (!reader.ReadText(key))
        {
            return false;
        }

        if (key == "id")
        {
            unsigned int valueMajor = 0;
            uint64_t value = 0;
            if (hasId || !reader.ReadHead(valueMajor, value) ||
                valueMajor != 0 || value > 0xffffffffULL)
            {
                return false;
            }
            parsedId = static_cast<uint32_t>(value);
            hasId = true;
        }
        else if (key == "role")
        {
            if (hasRole || !reader.ReadText(parsedRole))
            {
                return false;
            }
            hasRole = true;
        }
        else if (key == "exp")
        {
            int64_t value = 0;
            if (hasExpiry || !reader.ReadInteger(value))
            {
                return false;
            }
            parsedExpiry = static_cast<time_t>(value);
            hasExpiry = true;
        }
        else if (key == "sig")
        {
            if (hasSignature || !reader.ReadText(parsedSignature))
            {
                return false;
            }
            hasSignature = true;
        }
        else
        {
            return false;
        }
    }

    if (!reader.AtEnd() || !hasId || !hasRole ||
        !hasExpiry || !hasSignature)
    {
        return false;
    }

    nodeId = parsedId;
    role.swap(parsedRole);
    expiry = parsedExpiry;
    signature.swap(parsedSignature);

    NS_LOG_INFO("ZT-CBOR: Decoded CBOR identity for node " << nodeId);
    return true;
}

std::string
ZtCborCertificate::DecodeToCertificate(const std::string& encoded)
{
    uint32_t nodeId = 0;
    std::string role, signature;
    time_t expiry = 0;

    if (!Decode(encoded, nodeId, role, expiry, signature))
    {
        return "";
    }

    std::ostringstream output;
    output << "ID:" << nodeId
           << "|ROLE:" << role
           << "|EXP:" << static_cast<long long>(expiry)
           << "|SIG:" << signature;
    return output.str();
}

uint32_t
ZtCborCertificate::GetEncodedSize(uint32_t nodeId,
                                  const std::string& role,
                                  const std::string& signature)
{
    return GetEncodedSize(nodeId, role, static_cast<time_t>(0), signature);
}

uint32_t
ZtCborCertificate::GetEncodedSize(uint32_t nodeId,
                                  const std::string& role,
                                  time_t expiry,
                                  const std::string& signature)
{
    return static_cast<uint32_t>(
        Encode(nodeId, role, expiry, signature).size());
}

} // namespace ns3
