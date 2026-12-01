#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/internet-apps-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/zero-trust-iot-module.h"

using namespace ns3;

// ==================================================
// ZERO TRUST NODE ROLES
// ==================================================

struct ZtTopologyRoles
{
    NodeContainer iotDevices;

    Ptr<Node> pepGateway;

    Ptr<Node> pdpServer;

    Ptr<Node> protectedResource;
};

// ==================================================
// GLOBAL SOCKETS AND NODE IDENTIFIERS
// ==================================================

static Ptr<Socket> g_forwardSocket;

static uint32_t g_iotNodeId = 0;
static uint32_t g_pepNodeId = 1;

static uint32_t g_resourceReceived = 0;


// ==================================================
// FIND IP ADDRESS OF A NODE ON A LINK TO ITS PEER
// ==================================================

static Ipv4Address
FindAddressOnLink(
    Ptr<Node> node,
    Ptr<Node> peer)
{
    Ptr<Ipv4> ipv4 =
        node->GetObject<Ipv4>();

    for (uint32_t i = 0;
         i < node->GetNDevices();
         ++i)
    {
        Ptr<NetDevice> device =
            node->GetDevice(i);

        Ptr<Channel> channel =
            device->GetChannel();

        if (channel == nullptr)
        {
            continue;
        }

        bool connectedToPeer = false;

        for (uint32_t j = 0;
             j < channel->GetNDevices();
             ++j)
        {
            Ptr<NetDevice> otherDevice =
                channel->GetDevice(j);

            if (otherDevice->GetNode() == peer)
            {
                connectedToPeer = true;
                break;
            }
        }

        if (!connectedToPeer)
        {
            continue;
        }

        int32_t interfaceIndex =
            ipv4->GetInterfaceForDevice(device);

        if (interfaceIndex < 0)
        {
            continue;
        }

        for (uint32_t j = 0;
             j < ipv4->GetNAddresses(interfaceIndex);
             ++j)
        {
            Ipv4Address address =
                ipv4->GetAddress(
                    interfaceIndex,
                    j).GetLocal();

            if (address != Ipv4Address::GetLoopback() &&
                address != Ipv4Address::GetAny())
            {
                return address;
            }
        }
    }

    return Ipv4Address::GetAny();
}


// ==================================================
// PROTECTED RESOURCE RECEIVE CALLBACK
// ==================================================

static void
ResourceReceive(Ptr<Socket> socket)
{
    Address from;

    while (true)
    {
        Ptr<Packet> packet =
            socket->RecvFrom(from);

        if (packet == nullptr)
        {
            break;
        }

        g_resourceReceived++;

        std::cout
            << "[RESOURCE] Packet received successfully."
            << " Size: "
            << packet->GetSize()
            << " bytes"
            << " | Total received: "
            << g_resourceReceived
            << std::endl;
    }
}


// ==================================================
// PEP GATEWAY RECEIVE CALLBACK
// ==================================================

static void
GatewayReceive(Ptr<Socket> socket)
{
    Address from;

    while (true)
    {
        Ptr<Packet> packet =
            socket->RecvFrom(from);

        if (packet == nullptr)
        {
            break;
        }

        std::cout
            << "\n[PEP] UDP packet received from IoT device."
            << std::endl;

        // ==========================================
        // PDP: DYNAMIC TRUST EVALUATION
        // ==========================================

        ZtDynamicTrustScorer::OnPacketReceived(
            g_iotNodeId,
            g_pepNodeId,
            17,
            8080);

        // ==========================================
        // PEP: ENFORCE THE TRUST DECISION
        // ==========================================

        if (!ZtDynamicTrustScorer::IsSessionAllowed(
                g_iotNodeId,
                g_pepNodeId))
        {
            std::cout
                << "[PEP] ACCESS DENIED."
                << " Packet dropped."
                << std::endl;

            continue;
        }

        // ==========================================
        // FORWARD TO PROTECTED RESOURCE
        // ==========================================

        int sent =
            g_forwardSocket->Send(packet);

        if (sent >= 0)
        {
            std::cout
                << "[PEP] Trust check passed."
                << " Forwarding packet to protected resource."
                << std::endl;
        }
        else
        {
            std::cout
                << "[PEP] Packet forwarding failed."
                << std::endl;
        }
    }
}


// ==================================================
// IOT DEVICE: GENERATE ACTUAL UDP PACKETS
// ==================================================

static void
SendUdpPacket(
    Ptr<Socket> socket,
    uint32_t sequence)
{
    Ptr<Packet> packet =
        Create<Packet>(100);

    int sent =
        socket->Send(packet);

    if (sent >= 0)
    {
        std::cout
            << "\n[IOT] Sending UDP packet "
            << sequence
            << std::endl;
    }
    else
    {
        std::cout
            << "[IOT] UDP transmission failed."
            << std::endl;
    }
}


// ==================================================
// MAIN
// ==================================================

int
main(int argc, char *argv[])
{
    // ==============================================
    // RUNTIME CONFIGURATION
    // ==============================================

    double simTime = 15.0;

    CommandLine cmd;

    cmd.AddValue(
        "simTime",
        "Simulation time",
        simTime);

    cmd.Parse(argc, argv);

    // ==============================================
    // CREATE AUTOMATICALLY GENERATED MESH
    // ==============================================

    TopologyConfig config;

    config.topology = "mesh";

    config.nodeCount = 5;

    config.dataRate = "20Mbps";

    config.delay = "6ms";

    config.ipAddress = "172.16.60.25";

    config.networkBase = "172.16.60.0";

    TopologyInfo topologyInfo =
        BuildTopology(config);

    // ==============================================
    // ASSIGN ZERO TRUST ROLES
    // ==============================================

    ZtTopologyRoles roles;

    roles.iotDevices.Add(
        topologyInfo.nodes.Get(0));

    roles.pepGateway =
        topologyInfo.nodes.Get(1);

    // PDP is logically hosted on the gateway.
    roles.pdpServer =
        roles.pepGateway;

    roles.protectedResource =
        topologyInfo.nodes.Get(4);

    g_iotNodeId =
        roles.iotDevices.Get(0)->GetId();

    g_pepNodeId =
        roles.pepGateway->GetId();

    std::cout
        << "\n========== ZERO TRUST TOPOLOGY ==========\n";

    std::cout
        << "Topology           : Mesh\n";

    std::cout
        << "IoT Device         : Node "
        << roles.iotDevices.Get(0)->GetId()
        << std::endl;

    std::cout
        << "PEP Gateway        : Node "
        << roles.pepGateway->GetId()
        << std::endl;

    std::cout
        << "PDP Trust Engine   : Node "
        << roles.pdpServer->GetId()
        << " (co-located with PEP)"
        << std::endl;

    std::cout
        << "Protected Resource : Node "
        << roles.protectedResource->GetId()
        << std::endl;

    // ==============================================
    // IDENTIFY NETWORK ADDRESSES
    // ==============================================

    Ipv4Address gatewayAddress =
        FindAddressOnLink(
            roles.pepGateway,
            roles.iotDevices.Get(0));

    // Node 4 is connected directly to Node 3
    // in both our five-node Ring and Mesh examples.

    Ipv4Address resourceAddress =
        FindAddressOnLink(
            roles.protectedResource,
            topologyInfo.nodes.Get(3));

    if (gatewayAddress == Ipv4Address::GetAny() ||
        resourceAddress == Ipv4Address::GetAny())
    {
        NS_FATAL_ERROR(
            "Could not identify the required network interfaces.");
    }

    std::cout
        << "\nGateway IP         : "
        << gatewayAddress
        << std::endl;

    std::cout
        << "Resource IP        : "
        << resourceAddress
        << std::endl;

    std::cout
        << "==========================================\n";

    // ==============================================
    // RESOURCE SERVER: NODE 4
    // ==============================================

    Ptr<Socket> resourceSocket =
        Socket::CreateSocket(
            roles.protectedResource,
            UdpSocketFactory::GetTypeId());

    resourceSocket->Bind(
        InetSocketAddress(
            Ipv4Address::GetAny(),
            9000));

    resourceSocket->SetRecvCallback(
        MakeCallback(&ResourceReceive));

    // ==============================================
    // PEP GATEWAY: NODE 1
    // ==============================================

    Ptr<Socket> gatewaySocket =
        Socket::CreateSocket(
            roles.pepGateway,
            UdpSocketFactory::GetTypeId());

    gatewaySocket->Bind(
        InetSocketAddress(
            Ipv4Address::GetAny(),
            8080));

    gatewaySocket->SetRecvCallback(
        MakeCallback(&GatewayReceive));

    // ==============================================
    // GATEWAY FORWARDING SOCKET
    // ==============================================

    g_forwardSocket =
        Socket::CreateSocket(
            roles.pepGateway,
            UdpSocketFactory::GetTypeId());

    g_forwardSocket->Connect(
        InetSocketAddress(
            resourceAddress,
            9000));

    // ==============================================
    // IOT DEVICE: NODE 0
    // ==============================================

    Ptr<Socket> iotSocket =
        Socket::CreateSocket(
            roles.iotDevices.Get(0),
            UdpSocketFactory::GetTypeId());

    iotSocket->Connect(
        InetSocketAddress(
            gatewayAddress,
            8080));

    // ==============================================
    // ACTUAL NETWORK TRAFFIC
    // ==============================================

    // Initial packets.

    Simulator::Schedule(
        Seconds(1.0),
        &SendUdpPacket,
        iotSocket,
        1);

    Simulator::Schedule(
        Seconds(2.0),
        &SendUdpPacket,
        iotSocket,
        2);

    // High-frequency packet burst.

    Simulator::Schedule(
        Seconds(3.0),
        &SendUdpPacket,
        iotSocket,
        3);

    Simulator::Schedule(
        Seconds(3.05),
        &SendUdpPacket,
        iotSocket,
        4);

    Simulator::Schedule(
        Seconds(3.10),
        &SendUdpPacket,
        iotSocket,
        5);

    Simulator::Schedule(
        Seconds(3.15),
        &SendUdpPacket,
        iotSocket,
        6);

    Simulator::Schedule(
        Seconds(3.20),
        &SendUdpPacket,
        iotSocket,
        7);

    // Attempts after the session is expected
    // to be blocked.

    Simulator::Schedule(
        Seconds(7.0),
        &SendUdpPacket,
        iotSocket,
        8);

    Simulator::Schedule(
        Seconds(8.0),
        &SendUdpPacket,
        iotSocket,
        9);

    // ==============================================
    // RUN SIMULATION
    // ==============================================

    Simulator::Stop(
        Seconds(simTime));

    Simulator::Run();

    // ==============================================
    // FINAL RESULTS
    // ==============================================

    std::cout
        << "\n========== SIMULATION RESULTS ==========\n";

    std::cout
        << "Packets received by protected resource: "
        << g_resourceReceived
        << std::endl;

    std::cout
        << "========================================\n";

    Simulator::Destroy();

    return 0;
}
