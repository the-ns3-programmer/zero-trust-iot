#include "ns3/zt-certificate.h"

#include <iostream>
#include <ctime>
#include <string>

using namespace ns3;

bool TestCertificate(ZtCertType type, const std::string& name)
{
    ZtCertificate certificate(type);

    time_t expiry = std::time(nullptr) + 3600;

    std::cout << "\n[" << name << "]\n";

    std::string encoded =
        certificate.IssueCertificate(10, "sensor", expiry);

    if (encoded.empty())
    {
        std::cout << "Issuance: FAIL\n";
        return false;
    }

    std::cout << "Issuance: PASS\n";

    if (!certificate.VerifyCertificate(encoded))
    {
        std::cout << "Verification: FAIL\n";
        return false;
    }

    std::cout << "Verification: PASS\n";

    std::string identity =
        certificate.ExportIdentity(encoded);

    if (identity.empty())
    {
        std::cout << "Identity extraction: FAIL\n";
        return false;
    }

    std::cout << "Identity extraction: PASS\n";
    std::cout << "Identity: " << identity << "\n";

    return true;
}


int main()
{
    std::cout << "\n====================================\n";
    std::cout << " UNIFIED ZERO TRUST CERTIFICATE TEST\n";
    std::cout << "====================================\n";

    bool rsa = TestCertificate(CERT_RSA, "RSA");
    bool x509 = TestCertificate(CERT_X509, "X.509");
    bool cbor = TestCertificate(CERT_CBOR_CWT, "CBOR");

    std::cout << "\n====================================\n";
    std::cout << " TEST SUMMARY\n";
    std::cout << "====================================\n";

    std::cout << "RSA:  " << (rsa ? "PASS" : "FAIL") << "\n";
    std::cout << "X.509: " << (x509 ? "PASS" : "FAIL") << "\n";
    std::cout << "CBOR: " << (cbor ? "PASS" : "FAIL") << "\n";

    if (rsa && x509 && cbor)
    {
        std::cout << "\nOVERALL RESULT: PASS\n";
        return 0;
    }

    std::cout << "\nOVERALL RESULT: FAIL\n";
    return 1;
}
