
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/error-model.h"

#include "ns3/zt-certificate.h"
#include "ns3/zt-certificate-header.h"

#include <iostream>
#include <fstream>
#include <iomanip>
#include <string>
#include <map>
#include <limits>
#include <chrono>

using namespace ns3;

static ZtCertificate* g_certificate = nullptr;

static std::map<uint32_t, Time> g_sendTimes;

static uint32_t g_sent = 0;
static uint32_t g_received = 0;
static uint64_t g_receivedBytes = 0;

static double g_totalLatency = 0;
static double g_minLatency = std::numeric_limits<double>::max();
static double g_maxLatency = 0;

static double g_totalVerificationTime = 0;
static Time g_firstSend;
static Time g_lastReceive;

static const uint32_t PACKETS_PER_FORMAT = 100;
static const uint16_t PORT = 9000;


void
SendCertificate(Ptr<Socket> socket,
                const std::string& encoded,
                ZtCertType type,
                uint32_t sequence)
{
    std::string payload = std::to_string(sequence);

    Ptr<Packet> packet = Create<Packet>(
        reinterpret_cast<const uint8_t*>(payload.data()),
        payload.size());

    ZtCertificateHeader header;
    header.SetCertificate(type, encoded);
    packet->AddHeader(header);

    g_sendTimes[sequence] = Simulator::Now();

    if (g_sent == 0)
        g_firstSend = Simulator::Now();

    int result = socket->Send(packet);

    if (result >= 0)
        g_sent++;
    else
        g_sendTimes.erase(sequence);
}


void
ReceiveCertificate(Ptr<Socket> socket)
{
    Address from;
    Ptr<Packet> packet;

    while ((packet = socket->RecvFrom(from)))
    {
        g_receivedBytes += packet->GetSize();

        ZtCertificateHeader header;
        packet->RemoveHeader(header);

        uint8_t buffer[32] = {0};
        uint32_t length = packet->CopyData(buffer, sizeof(buffer));

        std::string payload(
            reinterpret_cast<char*>(buffer), length);

        uint32_t sequence = static_cast<uint32_t>(
            std::atoi(payload.c_str()));

        if (g_sendTimes.find(sequence) == g_sendTimes.end())
            continue;

        double latency =
            (Simulator::Now() - g_sendTimes[sequence])
                .GetMicroSeconds();

        g_totalLatency += latency;

        if (latency < g_minLatency)
            g_minLatency = latency;

        if (latency > g_maxLatency)
            g_maxLatency = latency;

        g_lastReceive = Simulator::Now();
        g_received++;

        auto start = std::chrono::steady_clock::now();

        bool valid = g_certificate->VerifyCertificate(
            header.GetEncodedCertificate());

        auto finish = std::chrono::steady_clock::now();

        double verificationTime =
            std::chrono::duration<double, std::micro>(
                finish - start).count();

        g_totalVerificationTime += verificationTime;

        if (!valid)
        {
            std::cout << "Certificate rejected: "
                      << sequence << "\n";
        }
    }
}


bool
RunExperiment(ZtCertType type,
              const std::string& formatName,
              const std::string& scenario,
              const std::string& dataRate,
              const std::string& delay,
              double errorRate,
              std::ofstream& csv)
{
    std::cout << "\n----------------------------------------\n";
    std::cout << "Format: " << formatName << "\n";
    std::cout << "Scenario: " << scenario << "\n";
    std::cout << "----------------------------------------\n";

    ZtCertificate certificate(type);
    g_certificate = &certificate;

    std::string encoded = certificate.IssueCertificate(
        10, "sensor", std::time(nullptr) + 3600);

    if (encoded.empty())
    {
        std::cout << "Certificate issuance: FAIL\n";
        return false;
    }

    g_sendTimes.clear();

    g_sent = 0;
    g_received = 0;
    g_receivedBytes = 0;

    g_totalLatency = 0;
    g_minLatency = std::numeric_limits<double>::max();
    g_maxLatency = 0;

    g_totalVerificationTime = 0;

    NodeContainer nodes;
    nodes.Create(2);

    InternetStackHelper internet;
    internet.Install(nodes);

    PointToPointHelper pointToPoint;

    pointToPoint.SetDeviceAttribute(
        "DataRate", StringValue(dataRate));

    pointToPoint.SetChannelAttribute(
        "Delay", StringValue(delay));

    NetDeviceContainer devices =
        pointToPoint.Install(nodes);

    // Controlled packet error model at the receiver.
    Ptr<RateErrorModel> errorModel =
        CreateObject<RateErrorModel>();

    errorModel->SetUnit(RateErrorModel::ERROR_UNIT_PACKET);
    errorModel->SetRate(errorRate);

    devices.Get(1)->SetAttribute(
        "ReceiveErrorModel", PointerValue(errorModel));

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0");

    Ipv4InterfaceContainer interfaces =
        address.Assign(devices);

    Ptr<Socket> receiver = Socket::CreateSocket(
        nodes.Get(1), UdpSocketFactory::GetTypeId());

    receiver->Bind(
        InetSocketAddress(Ipv4Address::GetAny(), PORT));

    receiver->SetRecvCallback(
        MakeCallback(&ReceiveCertificate));

    Ptr<Socket> sender = Socket::CreateSocket(
        nodes.Get(0), UdpSocketFactory::GetTypeId());

    sender->Connect(
        InetSocketAddress(interfaces.GetAddress(1), PORT));

    for (uint32_t i = 0; i < PACKETS_PER_FORMAT; i++)
    {
        Simulator::Schedule(
            Seconds(1.0 + i * 0.01),
            &SendCertificate,
            sender,
            encoded,
            type,
            i + 1);
    }

    Simulator::Stop(Seconds(4.0));
    Simulator::Run();

    uint32_t lost = g_sent - g_received;

    double lossPercentage =
        g_sent > 0 ? (100.0 * lost / g_sent) : 0;

    double deliveryRatio =
        g_sent > 0 ? (100.0 * g_received / g_sent) : 0;

    double averageLatency =
        g_received > 0 ? g_totalLatency / g_received : 0;

    double averageVerification =
        g_received > 0 ?
        g_totalVerificationTime / g_received : 0;

    double elapsed =
        (g_received > 0 ?
         (g_lastReceive - g_firstSend).GetSeconds() : 0);

    double throughput =
        elapsed > 0 ?
        (g_receivedBytes * 8.0 / elapsed / 1000.0) : 0;

    if (g_received == 0)
        g_minLatency = 0;

    std::cout << "Certificate size: "
              << encoded.size() << " bytes\n";

    std::cout << "Packets sent: "
              << g_sent << "\n";

    std::cout << "Packets received: "
              << g_received << "\n";

    std::cout << "Packets lost: "
              << lost << "\n";

    std::cout << std::fixed << std::setprecision(3);

    std::cout << "Packet loss: "
              << lossPercentage << "%\n";

    std::cout << "Delivery ratio: "
              << deliveryRatio << "%\n";

    std::cout << "Average latency: "
              << averageLatency / 1000.0 << " ms\n";

    std::cout << "Minimum latency: "
              << g_minLatency / 1000.0 << " ms\n";

    std::cout << "Maximum latency: "
              << g_maxLatency / 1000.0 << " ms\n";

    std::cout << "Average verification time: "
              << averageVerification << " us\n";

    std::cout << "Throughput: "
              << throughput << " Kbps\n";

    csv << scenario << ","
        << formatName << ","
        << encoded.size() << ","
        << g_sent << ","
        << g_received << ","
        << lost << ","
        << lossPercentage << ","
        << deliveryRatio << ","
        << averageLatency / 1000.0 << ","
        << g_minLatency / 1000.0 << ","
        << g_maxLatency / 1000.0 << ","
        << averageVerification << ","
        << throughput << "\n";

    sender->Close();
    receiver->Close();

    Simulator::Destroy();

    g_certificate = nullptr;

    return g_received > 0;
}


int
int main()
{
    RngSeedManager::SetSeed(12345);

    std::ofstream csv("certificate-results.csv");

    if (!csv.is_open())
    {
        std::cout << "Cannot create CSV file\n";
        return 1;
    }

    csv << "Scenario,Format,CertificateBytes,PacketsSent,"
        << "PacketsReceived,PacketsLost,LossPercent,"
        << "DeliveryRatio,AvgLatencyMs,MinLatencyMs,"
        << "MaxLatencyMs,AvgVerificationUs,ThroughputKbps\n";

    std::cout << "\n================================================\n";
    std::cout << " ZERO TRUST CERTIFICATE PERFORMANCE EVALUATION\n";
    std::cout << "================================================\n";

    bool allPassed = true;

    struct Scenario
    {
        std::string name;
        std::string rate;
        std::string delay;
        double error;
    };

    Scenario scenarios[] =
    {
        {"Low", "10Mbps", "2ms", 0.00},
        {"Moderate", "2Mbps", "10ms", 0.01},
        {"High", "512Kbps", "30ms", 0.05}
    };

    ZtCertType types[] =
    {
        CERT_RSA,
        CERT_X509,
        CERT_CBOR_CWT
    };

    std::string names[] =
    {
        "RSA",
        "X.509",
        "CBOR"
    };

    for (uint32_t s = 0; s < 3; s++)
    {
        std::cout << "\n\n========================================\n";
        std::cout << "NETWORK SCENARIO: "
                  << scenarios[s].name << "\n";
        std::cout << "========================================\n";

        for (uint32_t f = 0; f < 3; f++)
        {
            bool result = RunExperiment(
                types[f],
                names[f],
                scenarios[s].name,
                scenarios[s].rate,
                scenarios[s].delay,
                scenarios[s].error,
                csv);

            if (!result)
                allPassed = false;
        }
    }

    csv.close();

    std::cout << "\n================================================\n";
    std::cout << " EXPERIMENT SUMMARY\n";
    std::cout << "================================================\n";

    std::cout << "Total packet attempts: 900\n";
    std::cout << "Formats tested: RSA, X.509, CBOR\n";
    std::cout << "Network scenarios: 3\n";

    std::cout << "CSV report: certificate-results.csv\n";

    std::cout << "Overall execution: "
              << (allPassed ? "PASS" : "CHECK RESULTS")
              << "\n";

    std::cout << "================================================\n";

    return allPassed ? 0 : 1;
}

