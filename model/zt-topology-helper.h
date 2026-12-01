#ifndef ZT_TOPOLOGY_HELPER_H
#define ZT_TOPOLOGY_HELPER_H

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/internet-apps-module.h"

namespace ns3
{

struct TopologyConfig
{
    std::string topology;
    uint32_t nodeCount;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct PointToPointConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct StarConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    std::string networkDevice;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct RingConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct MeshConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct BusConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct TreeConfig
{
    uint32_t nodeCount;
    std::vector<std::pair<uint32_t, uint32_t>> connections;
    uint32_t depth;
    uint32_t branchingFactor;
    std::string networkDevice;
    std::string dataRate;
    std::string delay;
    std::string ipAddress;
    std::string networkBase;
};

struct SwitchConfig
{
    uint32_t portCount;
    std::string dataRate;
    std::string delay;
};

struct HubConfig
{
    uint32_t portCount;
    std::string dataRate;
    std::string delay;
};

struct DhcpConfig
{
    Ipv4Address networkAddress;
    Ipv4Mask subnetMask;
    Ipv4Address poolStart;
    Ipv4Address poolEnd;
};

struct NetworkSegment
{
    NodeContainer nodes;
    NetDeviceContainer devices;
    Ipv4Address networkAddress;
    Ipv4Mask subnetMask;
};

ApplicationContainer
InstallDhcp(
    const NodeContainer& nodes,
    const NetDeviceContainer& devices,
    const DhcpConfig& config);
    
struct TopologyInfo
{
    NodeContainer nodes;
    NetDeviceContainer devices;
    Ipv4InterfaceContainer interfaces;
    std::vector<NetworkSegment> segments;
};

TopologyInfo CreatePointToPointTopology(
    const PointToPointConfig& config);

TopologyInfo CreateStarTopology(
    const StarConfig& config);

TopologyInfo CreateRingTopology(
    const RingConfig& config);

TopologyInfo CreateMeshTopology(
    const MeshConfig& config);
   
TopologyInfo CreateBusTopology(
    const BusConfig& config);

TopologyInfo CreateTreeTopology(
    const TreeConfig& config);
    
NetDeviceContainer CreateSwitch(
    const NodeContainer& nodes,
    const SwitchConfig& config);
    
NetDeviceContainer CreateHub(
    const NodeContainer& nodes,
    const HubConfig& config);
    
Ipv4Address CalculateSubnet(
    const Ipv4Address& ipAddress,
    const Ipv4Mask& subnetMask);
    
TopologyInfo BuildTopology(
    const TopologyConfig& config);
}
#endif
