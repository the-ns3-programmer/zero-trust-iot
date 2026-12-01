#include "zt-certificate-format.h"

#include "zt-certificate.h"
#include "zt-x509-certificate.h"
#include "zt-cbor-certificate.h"
#include "zt-ecqv-certificate.h"
#include <sstream>
namespace ns3
{

namespace
{

// --------------------------------------------------
// RSA STRATEGY
// --------------------------------------------------

class RsaAdapter : public ZtCertificateFormat
{
public:
    RsaAdapter()
    {
        m_policy.SetCaPublicKey(m_authority.GetPublicKey());
    }

    std::string IssueCertificate(
        uint32_t id,
        const std::string& role,
        time_t expiry) override
    {
        return m_authority.SignIdentity(id, role, expiry);
    }

    bool VerifyCertificate(
        const std::string& cert) override
    {
        std::string content = cert;
        size_t pos = cert.find("|SIG:");

        if (pos == std::string::npos)
            return false;

        content = cert.substr(0, pos);

        uint32_t id = 0;
        std::string role;

        std::istringstream input(content);
        std::string token;

        try
        {
            while (std::getline(input, token, '|'))
            {
                if (token.compare(0, 3, "ID:") == 0)
                    id = static_cast<uint32_t>(
                        std::stoul(token.substr(3)));
                else if (token.compare(0, 5, "ROLE:") == 0)
                    role = token.substr(5);
            }
        }
        catch (...)
        {
            return false;
        }

        if (role.empty())
            return false;

        return m_policy.Authorize(id, role, cert);
    }

    std::string ExportIdentity(
        const std::string& cert) override
    {
        if (!VerifyCertificate(cert))
            return "";

        size_t pos = cert.find("|SIG:");

        if (pos == std::string::npos)
            return "";

        return cert.substr(0, pos);
    }

private:
    CertificateAuthority m_authority;
    ZtPolicyEngineWithCert m_policy;
};


// --------------------------------------------------
// X.509 STRATEGY
// --------------------------------------------------

class X509Adapter : public ZtCertificateFormat
{
public:
    std::string IssueCertificate(
        uint32_t id,
        const std::string& role,
        time_t expiry) override
    {
        return m_impl.IssueCertificate(id, role, expiry);
    }

    bool VerifyCertificate(
        const std::string& cert) override
    {
        return m_impl.VerifyCertificate(cert);
    }

    std::string ExportIdentity(
        const std::string& cert) override
    {
        return m_impl.ExportIdentity(cert);
    }

private:
    ZtX509Certificate m_impl;
};


// --------------------------------------------------
// CBOR STRATEGY
// Uses the actual ECDSA implementation.
// --------------------------------------------------

class CborAdapter : public ZtCertificateFormat
{
public:
    std::string IssueCertificate(
        uint32_t id,
        const std::string& role,
        time_t expiry) override
    {
        return m_impl.IssueCertificate(id, role, expiry);
    }

    bool VerifyCertificate(
        const std::string& cert) override
    {
        return m_impl.VerifyCertificate(cert);
    }

    std::string ExportIdentity(
        const std::string& cert) override
    {
        return m_impl.ExportIdentity(cert);
    }

private:
    ZtCborCertificate m_impl;
};


// --------------------------------------------------
// ECQV DEMONSTRATION ADAPTER
// Not a genuine ECQV implementation.
// --------------------------------------------------

class EcqvAdapter : public ZtCertificateFormat
{
public:
    std::string IssueCertificate(
        uint32_t id,
        const std::string& role,
        time_t expiry) override
    {
        return m_impl.IssueCertificate(id, role, expiry);
    }

    bool VerifyCertificate(
        const std::string& cert) override
    {
        return m_impl.VerifyCertificate(cert);
    }

    std::string ExportIdentity(
        const std::string& cert) override
    {
        return m_impl.RecoverIdentity(cert);
    }

private:
    ZtEcqvCertificate m_impl;
};

} // anonymous namespace


// --------------------------------------------------
// FACTORY
// --------------------------------------------------

std::unique_ptr<ZtCertificateFormat>
ZtCertificateFactory::Create(ZtCertType type)
{
    switch (type)
    {
        case CERT_RSA:
            return std::unique_ptr<ZtCertificateFormat>(
                new RsaAdapter());

        case CERT_X509:
            return std::unique_ptr<ZtCertificateFormat>(
                new X509Adapter());

        case CERT_CBOR_CWT:
            return std::unique_ptr<ZtCertificateFormat>(
                new CborAdapter());

        case CERT_ECQV:
            return std::unique_ptr<ZtCertificateFormat>(
                new EcqvAdapter());

        default:
            return std::unique_ptr<ZtCertificateFormat>();
    }
}


ZtCertType
ZtCertificateFactory::SelectFormat(
    ZtCertificateScenario scenario)
{
    switch (scenario)
    {
        case SCENARIO_ENTERPRISE:
            return CERT_X509;

        case SCENARIO_CONSTRAINED_IOT:
            return CERT_CBOR_CWT;

        case SCENARIO_EXPERIMENTAL:
            return CERT_ECQV;

        default:
            return CERT_RSA;
    }
}


std::unique_ptr<ZtCertificateFormat>
ZtCertificateFactory::CreateForScenario(
    ZtCertificateScenario scenario)
{
    return Create(SelectFormat(scenario));
}

} // namespace ns3
