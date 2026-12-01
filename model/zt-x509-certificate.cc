#include "zt-x509-certificate.h"

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>
#include <sstream>
#include <string>

namespace ns3
{
namespace
{
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;

bool AddNameEntry(X509_NAME* name, const char* field, const std::string& value)
{
    return X509_NAME_add_entry_by_txt(
        name, field, MBSTRING_UTF8,
        reinterpret_cast<const unsigned char*>(value.c_str()),
        -1, -1, 0) == 1;
}

bool ReadSubjectField(X509* cert, const char* field, std::string& value)
{
    X509_NAME* subject = X509_get_subject_name(cert);
    int index = X509_NAME_get_index_by_NID(
        subject, OBJ_txt2nid(field), -1);
    if (index < 0) return false;

    X509_NAME_ENTRY* entry = X509_NAME_get_entry(subject, index);
    ASN1_STRING* data = X509_NAME_ENTRY_get_data(entry);
    unsigned char* utf8 = nullptr;
    int length = ASN1_STRING_to_UTF8(&utf8, data);
    if (length < 0) return false;

    value.assign(reinterpret_cast<char*>(utf8), static_cast<size_t>(length));
    OPENSSL_free(utf8);
    return true;
}

bool ParsePem(const std::string& pem, X509Ptr& cert)
{
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    if (!bio) return false;
    X509* raw = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) return false;
    cert.reset(raw);
    return true;
}

bool CertificateNotExpired(X509* cert)
{
    return X509_cmp_current_time(X509_get0_notBefore(cert)) <= 0 &&
           X509_cmp_current_time(X509_get0_notAfter(cert)) >= 0;
}
} // namespace

ZtX509Certificate::ZtX509Certificate()
    : m_caPrivateKey(nullptr)
{
    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!context) return;

    bool ok = EVP_PKEY_keygen_init(context) > 0 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
                  context, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(context, &m_caPrivateKey) > 0;
    EVP_PKEY_CTX_free(context);

    if (!ok && m_caPrivateKey)
    {
        EVP_PKEY_free(m_caPrivateKey);
        m_caPrivateKey = nullptr;
    }
}

ZtX509Certificate::~ZtX509Certificate()
{
    if (m_caPrivateKey) EVP_PKEY_free(m_caPrivateKey);
}

std::string
ZtX509Certificate::IssueCertificate(uint32_t nodeId,
                                    const std::string& role,
                                    time_t expiry)
{
    if (!m_caPrivateKey || role.empty() ||
        role.find('\n') != std::string::npos ||
        role.find('\r') != std::string::npos ||
        expiry <= std::time(nullptr))
    {
        return "";
    }

    X509Ptr cert(X509_new(), X509_free);
    if (!cert || X509_set_version(cert.get(), 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()),
                         static_cast<long>(nodeId) + 1) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) ||
        !ASN1_TIME_set(X509_getm_notAfter(cert.get()), expiry))
    {
        return "";
    }

    EVP_PKEY_CTX* nodeContext = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY* nodeKey = nullptr;
    bool nodeKeyOk = nodeContext &&
        EVP_PKEY_keygen_init(nodeContext) > 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
            nodeContext, NID_X9_62_prime256v1) > 0 &&
        EVP_PKEY_keygen(nodeContext, &nodeKey) > 0;
    if (nodeContext) EVP_PKEY_CTX_free(nodeContext);
    if (!nodeKeyOk || !nodeKey)
    {
        if (nodeKey) EVP_PKEY_free(nodeKey);
        return "";
    }
    const int publicKeySet = X509_set_pubkey(cert.get(), nodeKey);
    EVP_PKEY_free(nodeKey);
    if (publicKeySet != 1) return "";

    X509_NAME* subject = X509_get_subject_name(cert.get());
    std::ostringstream node;
    node << nodeId;
    if (!AddNameEntry(subject, "CN", "ZT Node " + node.str()) ||
        !AddNameEntry(subject, "OU", role))
    {
        return "";
    }

    X509_NAME* issuer = X509_get_issuer_name(cert.get());
    if (!AddNameEntry(issuer, "CN", "Zero Trust IoT Root CA")) return "";

    X509V3_CTX extensionContext;
    X509V3_set_ctx(&extensionContext, cert.get(), cert.get(), nullptr, nullptr, 0);
    X509_EXTENSION* basic = X509V3_EXT_conf_nid(
        nullptr, &extensionContext, NID_basic_constraints,
        const_cast<char*>("critical,CA:FALSE"));
    if (!basic) return "";
    X509_add_ext(cert.get(), basic, -1);
    X509_EXTENSION_free(basic);

    if (X509_sign(cert.get(), m_caPrivateKey, EVP_sha256()) <= 0) return "";

    BioPtr output(BIO_new(BIO_s_mem()), BIO_free);
    if (!output || PEM_write_bio_X509(output.get(), cert.get()) != 1) return "";

    BUF_MEM* memory = nullptr;
    BIO_get_mem_ptr(output.get(), &memory);
    if (!memory || !memory->data) return "";
    return std::string(memory->data, memory->length);
}

bool
ZtX509Certificate::VerifyCertificate(const std::string& certificate)
{
    if (!m_caPrivateKey) return false;
    X509Ptr cert(nullptr, X509_free);
    if (!ParsePem(certificate, cert)) return false;

    EVP_PKEY* caPublicKey = m_caPrivateKey;
    if (X509_verify(cert.get(), caPublicKey) != 1 ||
        !CertificateNotExpired(cert.get()))
    {
        return false;
    }

    std::string issuer;
    X509_NAME* issuerName = X509_get_issuer_name(cert.get());
    int index = X509_NAME_get_index_by_NID(issuerName, NID_commonName, -1);
    if (index < 0) return false;
    X509_NAME_ENTRY* entry = X509_NAME_get_entry(issuerName, index);
    unsigned char* utf8 = nullptr;
    int length = ASN1_STRING_to_UTF8(
        &utf8, X509_NAME_ENTRY_get_data(entry));
    if (length < 0) return false;
    issuer.assign(reinterpret_cast<char*>(utf8), static_cast<size_t>(length));
    OPENSSL_free(utf8);
    return issuer == "Zero Trust IoT Root CA";
}

std::string
ZtX509Certificate::ExportIdentity(const std::string& certificate)
{
    if (!VerifyCertificate(certificate)) return "";

    X509Ptr cert(nullptr, X509_free);
    if (!ParsePem(certificate, cert)) return "";

    std::string commonName, role;
    if (!ReadSubjectField(cert.get(), "CN", commonName) ||
        !ReadSubjectField(cert.get(), "OU", role))
    {
        return "";
    }

    const std::string prefix = "ZT Node ";
    if (commonName.compare(0, prefix.size(), prefix) != 0) return "";
    std::string nodeId = commonName.substr(prefix.size());

    struct tm expiryTm;
    if (ASN1_TIME_to_tm(X509_get0_notAfter(cert.get()), &expiryTm) != 1)
        return "";

    time_t expiry = timegm(&expiryTm);
    std::ostringstream identity;
    identity << "ID:" << nodeId
             << "|ROLE:" << role
             << "|EXP:" << static_cast<long long>(expiry)
             << "|SIG:X509-ECDSA-SHA256";
    return identity.str();
}
} // namespace ns3
