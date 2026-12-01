#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/zero-trust-iot-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/ipv4-address-helper.h"
#include "ns3/node-container.h"
#include "ns3/net-device-container.h"
#include "ns3/ipv4-interface-container.h"
#include "ns3/internet-apps-module.h"

using namespace ns3;

static void SendNormal(uint32_t src, uint32_t dst)
{
    std::cout << "Normal packet" << std::endl;
    ZtDynamicTrustScorer::OnPacketReceived(src, dst, 6, 8080);
}

static void SendBurst(uint32_t src, uint32_t dst)
{
    std::cout << "Violation burst" << std::endl;

    for (int i = 0; i < 5; ++i)
    {
        Simulator::Schedule(MilliSeconds(i * 50),
            &ZtDynamicTrustScorer::OnPacketReceived,
            src, dst, 6, 8080);
    }
}




int main(int argc, char *argv[])
{
    //--------------------------------------------------
    // Runtime Parameters
    //--------------------------------------------------
    //Stage 1: Correct the network	Remove the auxiliary hub from Ring/Mesh, assign per-link static IP addresses, and configure routing.	4–6 hours	Actual Ring/Mesh links support end-to-end communication.
//Stage 2: Simplify the helper	Automatically generate Ring/Mesh connections and retain DHCP for supported broadcast-domain topologies.	2–4 hours	Standard topologies can be created using parameters such as nodeCount.
//Stage 3: Integrate Zero Trust	Introduce node roles, generate real UDP traffic, and connect packet reception to the existing scorer.	5–7 hours	Real network traffic reaches the scorer and affects the intended trust decisions.

    //StarConfig config;

//config.nodeCount = 6;

/*config.connections = {
    {2, 0},
    {2, 1},
    {2, 3},
    {2, 4},
    {2, 5}
};

config.networkDevice = "switch";

config.dataRate = "20Mbps";
config.delay = "6ms";
config.ipAddress = "172.16.20.25";
*/
/*LogComponentEnable(
    "DhcpServer",
    LOG_LEVEL_ALL);

LogComponentEnable(
    "DhcpClient",
    LOG_LEVEL_ALL);
    */

TopologyConfig config;

config.topology = "mesh";
config.nodeCount = 5;

config.dataRate = "20Mbps";
config.delay = "6ms";

config.ipAddress = "172.16.60.25";
config.networkBase = "172.16.60.0";

TopologyInfo topologyInfo =
    BuildTopology(config);


    double simTime = 15.0;
    double trustThreshold = 50.0;
    double trafficRate = 1.0;

    CommandLine cmd;


    cmd.AddValue("simTime",
                 "Simulation time (seconds)",
                 simTime);

    cmd.AddValue("trust",
                 "Trust threshold",
                 trustThreshold);

    cmd.AddValue("traffic",
                 "Traffic generation rate",
                 trafficRate);
                 

    cmd.Parse(argc, argv);

    //--------------------------------------------------
    // Print Selected Configuration
    //--------------------------------------------------

    std::cout << "\n========== Runtime Configuration ==========\n";

    std::cout << "Topology       : "
          << config.topology << std::endl;

std::cout << "Nodes          : "
          << config.nodeCount << std::endl;
    std::cout << "Simulation Time: " << simTime << " s" << std::endl;
    std::cout << "Trust Threshold: " << trustThreshold << std::endl;
    std::cout << "Traffic Rate   : " << trafficRate << std::endl;
    std::cout << "Data Rate      : " << config.dataRate << std::endl;
    std::cout << "Link Delay     : " << config.delay << std::endl;
    std::cout << "Input IP       : "
          << config.ipAddress << std::endl;
    std::cout << "Network Base   : " << config.networkBase << std::endl;
    uint32_t connectionCount = 0;

if (config.topology == "mesh")
{
    connectionCount =
        config.nodeCount * (config.nodeCount - 1) / 2;
}
else if (config.topology == "ring")
{
    connectionCount = config.nodeCount;
}

std::cout << "Connections    : "
          << connectionCount << std::endl;

    std::cout << "==========================================\n\n";

//--------------------------------------------------
// Create Selected Topology
//--------------------------------------------------
    
//--------------------------------------------------
// Reusable Switch Test
//--------------------------------------------------

NodeContainer switchNodes;
switchNodes.Create(3);

SwitchConfig switchConfig;

switchConfig.portCount = 3;
switchConfig.dataRate = "10Mbps";
switchConfig.delay = "2ms";

NetDeviceContainer switchDevices =
    CreateSwitch(switchNodes, switchConfig);

std::cout << "Switch Test     : SUCCESS" << std::endl;
std::cout << "Switch Nodes    : "
          << switchNodes.GetN() << std::endl;
std::cout << "Switch Devices  : "
          << switchDevices.GetN() << std::endl;
          
//--------------------------------------------------
// Reusable Hub Test
//--------------------------------------------------

NodeContainer hubNodes;
hubNodes.Create(3);

HubConfig hubConfig;

hubConfig.portCount = 3;
hubConfig.dataRate = "10Mbps";
hubConfig.delay = "2ms";

NetDeviceContainer hubDevices =
    CreateHub(hubNodes, hubConfig);

std::cout << "Hub Test        : SUCCESS" << std::endl;
std::cout << "Hub Nodes       : "
          << hubNodes.GetN() << std::endl;
std::cout << "Hub Devices     : "
          << hubDevices.GetN() << std::endl;

Simulator::Schedule(
    Seconds(10.0),
    [&topologyInfo]()
    {
        std::cout
            << "\n========== Mesh Static IP Addresses ==========\n";

        for (uint32_t i = 0;
             i < topologyInfo.nodes.GetN();
             ++i)
        {
            Ptr<Ipv4> ipv4 =
                topologyInfo.nodes.Get(i)
                    ->GetObject<Ipv4>();

            std::cout << "Node "
                      << i
                      << ":\n";

            for (uint32_t j = 0;
                 j < ipv4->GetNInterfaces();
                 ++j)
            {
                for (uint32_t k = 0;
                     k < ipv4->GetNAddresses(j);
                     ++k)
                {
                    std::cout
                        << "  "
                        << ipv4->GetAddress(j, k)
                        << std::endl;
                }
            }
        }

        std::cout
            << "=========================================\n";
    });

uint32_t src = 0;
uint32_t dst = 1;
    Simulator::Schedule(Seconds(1.0), &SendNormal, src, dst);
    Simulator::Schedule(Seconds(2.0), &SendNormal, src, dst);
    Simulator::Schedule(Seconds(3.0), &SendBurst, src, dst);
    Simulator::Schedule(Seconds(7.0), &SendNormal, src, dst);
    Simulator::Schedule(Seconds(8.0), &SendBurst, src, dst);

    Simulator::Stop(Seconds(simTime));

    Simulator::Run();
    Simulator::Destroy();

    return 0;
}


