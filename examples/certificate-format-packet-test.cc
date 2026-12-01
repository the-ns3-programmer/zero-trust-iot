
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/zt-certificate-format.h"
#include "ns3/zt-certificate-header.h"

#include <iostream>
#include <memory>
#include <ctime>
#include <string>

using namespace ns3;

bool
TestCertificateFormat(ZtCertificateScenario scenario,
                      const std::string& formatName,
                      ZtCertType expectedType)
{
    std::unique_ptr<ZtCertificateFormat> format =
        ZtCertificateFactory::CreateForScenario(scenario);

    if (!format)
    {
        std::cout << formatName << " factory creation: FAIL\n";
        return false;
    }

    time_t expiry = std::time(nullptr) + 3600;

    std::string cert = format->Issue(10, "sensor", expiry);

    if (cert.empty())
    {
        std::cout << formatName << " certificate issuance: FAIL\n";
        return false;
    }

    bool valid = format->Verify(cert);

    std::cout << formatName << " certificate issuance: PASS\n";
    std::cout << formatName << " certificate verification: "
              << (valid ? "PASS" : "FAIL") << "\n";

    if (!valid)
    {
        return false;
    }

    std::string identity = format->ExportIdentity(cert);

    if (identity.empty())
    {
        std::cout << formatName << " identity extraction: FAIL\n";
        return false;
    }

    std::cout << formatName << " identity extraction: PASS\n";

    // Test packet-header round-trip for the selected format.
    ZtCertificateHeader header;
    header.SetCertificate(expectedType, cert);

    Ptr<Packet> packet = Create<Packet>();
    packet->AddHeader(header);

    ZtCertificateHeader received;
    packet->RemoveHeader(received);

    bool packetValid =
        received.GetCertificateType() == expectedType &&
        received.GetEncodedCertificate() == cert;

    std::cout << formatName << " packet-header round-trip: "
              << (packetValid ? "PASS" : "FAIL") << "\n";

    std::cout << formatName << " certificate payload: "
              << cert.size() << " bytes\n";

    std::cout << formatName << " header size: "
              << header.GetSerializedSize() << " bytes\n";

    return packetValid;
}

int
int main()
{
    std::cout << "\n========================================\n";
    std::cout << " ZERO TRUST CERTIFICATE FORMAT TEST\n";
    std::cout << "========================================\n\n";

    bool x509Result =
        TestCertificateFormat(
            SCENARIO_ENTERPRISE,
            "X.509",
            CERT_X509);

    std::cout << "\n";

    bool cborResult =
        TestCertificateFormat(
            SCENARIO_CONSTRAINED_IOT,
            "CBOR",
            CERT_CBOR_CWT);

    std::cout << "\n";

    bool ecqvResult =
        TestCertificateFormat(
            SCENARIO_EXPERIMENTAL,
            "ECQV DEMONSTRATION",
            CERT_ECQV);

    std::cout << "\n========================================\n";
    std::cout << " TEST SUMMARY\n";
    std::cout << "========================================\n";

    std::cout << "X.509: "
              << (x509Result ? "PASS" : "FAIL") << "\n";

    std::cout << "CBOR: "
              << (cborResult ? "PASS" : "FAIL") << "\n";

    std::cout << "ECQV demonstration: "
              << (ecqvResult ? "PASS" : "FAIL") << "\n";

    bool allPassed = x509Result && cborResult && ecqvResult;

    std::cout << "\nOverall result: "
              << (allPassed ? "PASS" : "FAIL") << "\n";

    return allPassed ? 0 : 1;
}

