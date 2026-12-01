#include "zt-ecqv-certificate.h"

#include <ctime>
#include <sstream>
#include <string>

namespace ns3
{
namespace
{
bool GetField(const std::string& certificate,
              const std::string& key,
              std::string& value)
{
    const std::string prefix = key + ":";
    std::istringstream input(certificate);
    std::string line;

    while (std::getline(input, line))
    {
        if (line.compare(0, prefix.size(), prefix) == 0)
        {
            value = line.substr(prefix.size());
            while (!value.empty() && value[0] == ' ')
            {
                value.erase(0, 1);
            }
            return true;
        }
    }
    return false;
}

bool ParseExpiry(const std::string& text, time_t& expiry)
{
    try
    {
        size_t used = 0;
        long long value = std::stoll(text, &used);
        if (used != text.size())
        {
            return false;
        }
        expiry = static_cast<time_t>(value);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
}

ZtEcqvCertificate::ZtEcqvCertificate()
{
    GenerateCA();
}

void
ZtEcqvCertificate::GenerateCA()
{
    caKeyInfo = "ECQV ROOT CA";
}

std::string
ZtEcqvCertificate::IssueCertificate(uint32_t nodeId,
                                    const std::string& role,
                                    time_t expiry)
{
    // ECQV reconstruction remains a labelled placeholder in this prototype.
    if (role.empty() || role.find('\n') != std::string::npos ||
        role.find('\r') != std::string::npos)
    {
        return "";
    }

    std::ostringstream cert;
    cert << "-----BEGIN ECQV CERTIFICATE-----\n"
         << "TYPE: ECQV-STYLE (DEMONSTRATION)\n"
         << "NODE: " << nodeId << "\n"
         << "ROLE: " << role << "\n"
         << "EXP: " << static_cast<long long>(expiry) << "\n"
         << "RECON: ECC-POINT-DATA (PLACEHOLDER; NO ECQV RECONSTRUCTION)\n"
         << "ISSUER: " << caKeyInfo << "\n"
         << "CRYPTOGRAPHIC_STATUS: NOT_CRYPTOGRAPHICALLY_VERIFIED\n"
         << "-----END ECQV CERTIFICATE-----";

    return cert.str();
}

bool
ZtEcqvCertificate::VerifyCertificate(const std::string& certificate)
{
    if (certificate.find("-----BEGIN ECQV CERTIFICATE-----") != 0 ||
        certificate.find("-----END ECQV CERTIFICATE-----") == std::string::npos)
    {
        return false;
    }

    std::string nodeText, role, expiryText, reconstruction, issuer;
    time_t expiry = 0;

    if (!GetField(certificate, "NODE", nodeText) ||
        !GetField(certificate, "ROLE", role) ||
        !GetField(certificate, "EXP", expiryText) ||
        !GetField(certificate, "RECON", reconstruction) ||
        !GetField(certificate, "ISSUER", issuer) ||
        !ParseExpiry(expiryText, expiry))
    {
        return false;
    }

    try
    {
        size_t used = 0;
        unsigned long node = std::stoul(nodeText, &used);
        if (used != nodeText.size() || node > 0xffffffffUL)
        {
            return false;
        }
    }
    catch (...)
    {
        return false;
    }

    return !role.empty() &&
           !reconstruction.empty() &&
           issuer == caKeyInfo &&
           std::time(nullptr) <= expiry;
}

std::string
ZtEcqvCertificate::RecoverIdentity(const std::string& certificate)
{
    if (!VerifyCertificate(certificate))
    {
        return "";
    }

    std::string nodeText, role, expiryText;
    if (!GetField(certificate, "NODE", nodeText) ||
        !GetField(certificate, "ROLE", role) ||
        !GetField(certificate, "EXP", expiryText))
    {
        return "";
    }

    // This extracts the fields; it does not perform ECQV public-key recovery.
    return "ID:" + nodeText +
           "|ROLE:" + role +
           "|EXP:" + expiryText +
           "|SIG:ECQV-MOCK";
}

} // namespace ns3
