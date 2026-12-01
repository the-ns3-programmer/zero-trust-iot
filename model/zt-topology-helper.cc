#include "zt-topology-helper.h"
#include <sstream>
#include "ns3/csma-module.h"
#include "ns3/bridge-module.h"
#include "ns3/internet-apps-module.h"

namespace ns3
{

TopologyInfo
CreatePointToPointTopology(const PointToPointConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 2)
    {
        NS_FATAL_ERROR(
            "Point-to-Point topology requires at least 2 nodes.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    PointToPointHelper pointToPoint;

    pointToPoint.SetDeviceAttribute(
        "DataRate",
        StringValue(config.dataRate));

    pointToPoint.SetChannelAttribute(
        "Delay",
        StringValue(config.delay));

    Ipv4AddressHelper address;

    address.SetBase(
        config.networkBase.c_str(),
        "255.255.255.0");

    for (const auto& connection : config.connections)
    {
        uint32_t src = connection.first;
        uint32_t dst = connection.second;

        if (src >= config.nodeCount ||
            dst >= config.nodeCount)
        {
            NS_FATAL_ERROR(
                "Invalid node index in Point-to-Point connection.");
        }

        NodeContainer pair(
            topology.nodes.Get(src),
            topology.nodes.Get(dst));

        NetDeviceContainer devices =
            pointToPoint.Install(pair);

        topology.devices.Add(devices);

        topology.interfaces.Add(
            address.Assign(devices));

        address.NewNetwork();
    }

    return topology;
}

TopologyInfo
CreateStarTopology(const StarConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 2)
    {
        NS_FATAL_ERROR(
            "Star topology requires at least 2 nodes.");
    }

    if (config.networkDevice != "switch" &&
        config.networkDevice != "hub")
    {
        NS_FATAL_ERROR(
            "Star network device must be 'switch' or 'hub'.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    /*
     * Create the Layer-2 Star structure.
     */
    if (config.networkDevice == "switch")
    {
        SwitchConfig switchConfig;

        switchConfig.portCount =
            config.nodeCount;

        switchConfig.dataRate =
            config.dataRate;

        switchConfig.delay =
            config.delay;

        topology.devices =
            CreateSwitch(
                topology.nodes,
                switchConfig);
    }
    else
    {
        HubConfig hubConfig;

        hubConfig.portCount =
            config.nodeCount;

        hubConfig.dataRate =
            config.dataRate;

        hubConfig.delay =
            config.delay;

        topology.devices =
            CreateHub(
                topology.nodes,
                hubConfig);
    }

    /*
     * Calculate subnet from the supplied IP.
     */
    Ipv4Address inputIp(
        config.ipAddress.c_str());

    Ipv4Mask subnetMask(
        "255.255.255.0");

    Ipv4Address subnet =
        CalculateSubnet(
            inputIp,
            subnetMask);

    /*
     * Configure DHCP.
     */
    DhcpConfig dhcpConfig;

    dhcpConfig.networkAddress =
        subnet;

    dhcpConfig.subnetMask =
        subnetMask;

    uint32_t subnetValue =
        subnet.Get();

    dhcpConfig.poolStart =
        Ipv4Address(
            (subnetValue & 0xFFFFFF00) | 10);

    dhcpConfig.poolEnd =
        Ipv4Address(
            (subnetValue & 0xFFFFFF00) | 250);

    InstallDhcp(
        topology.nodes,
        topology.devices,
        dhcpConfig);

    return topology;
}

TopologyInfo
CreateRingTopology(const RingConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 3)
    {
        NS_FATAL_ERROR(
            "Ring topology requires at least 3 nodes.");
    }

    if (config.connections.empty())
    {
        NS_FATAL_ERROR(
            "Ring topology requires at least one connection.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    PointToPointHelper p2p;

    p2p.SetDeviceAttribute(
        "DataRate",
        StringValue(config.dataRate));

    p2p.SetChannelAttribute(
        "Delay",
        StringValue(config.delay));

    Ipv4Address inputIp(config.ipAddress.c_str());

    Ipv4Mask subnetMask("255.255.255.0");

    Ipv4Address subnet =
        CalculateSubnet(inputIp, subnetMask);

    Ipv4AddressHelper address;
    address.SetBase(subnet, subnetMask);

    for (const auto& connection : config.connections)
    {
        uint32_t nodeA = connection.first;
        uint32_t nodeB = connection.second;

        if (nodeA >= config.nodeCount ||
            nodeB >= config.nodeCount ||
            nodeA == nodeB)
        {
            NS_FATAL_ERROR(
                "Invalid Ring connection.");
        }

        NodeContainer pair(
            topology.nodes.Get(nodeA),
            topology.nodes.Get(nodeB));

        NetDeviceContainer devices =
            p2p.Install(pair);

        topology.devices.Add(devices);

        Ipv4InterfaceContainer interfaces =
            address.Assign(devices);

        topology.interfaces.Add(interfaces);

        address.NewNetwork();
    }

    // Build routes across the actual Ring links.
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    return topology;
}

TopologyInfo
CreateMeshTopology(const MeshConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 2)
    {
        NS_FATAL_ERROR(
            "Mesh topology requires at least 2 nodes.");
    }

    if (config.connections.empty())
    {
        NS_FATAL_ERROR(
            "Mesh topology requires at least one connection.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    PointToPointHelper p2p;

    p2p.SetDeviceAttribute(
        "DataRate",
        StringValue(config.dataRate));

    p2p.SetChannelAttribute(
        "Delay",
        StringValue(config.delay));

    Ipv4Address inputIp(config.ipAddress.c_str());

    Ipv4Mask subnetMask("255.255.255.0");

    Ipv4Address subnet =
        CalculateSubnet(inputIp, subnetMask);

    Ipv4AddressHelper address;
    address.SetBase(subnet, subnetMask);

    for (const auto& connection : config.connections)
    {
        uint32_t src = connection.first;
        uint32_t dst = connection.second;

        if (src >= config.nodeCount ||
            dst >= config.nodeCount ||
            src == dst)
        {
            NS_FATAL_ERROR(
                "Invalid Mesh connection.");
        }

        NodeContainer pair(
            topology.nodes.Get(src),
            topology.nodes.Get(dst));

        NetDeviceContainer devices =
            p2p.Install(pair);

        topology.devices.Add(devices);

        Ipv4InterfaceContainer interfaces =
            address.Assign(devices);

        topology.interfaces.Add(interfaces);

        address.NewNetwork();
    }

    // Build routes across the actual Mesh links.
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    return topology;
}

TopologyInfo
CreateTreeTopology(const TreeConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 2)
    {
        NS_FATAL_ERROR(
            "Tree topology requires at least 2 nodes.");
    }

    if (config.branchingFactor < 1)
    {
        NS_FATAL_ERROR(
            "Tree branching factor must be at least 1.");
    }

    if (config.networkDevice != "switch")
    {
        NS_FATAL_ERROR(
            "Tree topology requires networkDevice = 'switch'.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    /*
     * Calculate the base subnet from the supplied IP.
     */
    Ipv4Address inputIp(
        config.ipAddress.c_str());

    Ipv4Mask subnetMask(
        "255.255.255.0");

    Ipv4Address baseSubnet =
        CalculateSubnet(
            inputIp,
            subnetMask);

    uint32_t baseSubnetValue =
        baseSubnet.Get();

    /*
     * Create one switched segment for every
     * parent having at least one child.
     */
    for (uint32_t parent = 0;
         parent < config.nodeCount;
         ++parent)
    {
        std::vector<uint32_t> children;

        for (uint32_t child = 1;
             child < config.nodeCount;
             ++child)
        {
            uint32_t calculatedParent =
                (child - 1) /
                config.branchingFactor;

            if (calculatedParent == parent)
            {
                children.push_back(child);
            }
        }

        if (children.empty())
        {
            continue;
        }

        /*
         * Create the nodes belonging to this
         * Layer-2 segment.
         */
        NodeContainer segmentNodes;

        segmentNodes.Add(
            topology.nodes.Get(parent));

        for (uint32_t child : children)
        {
            segmentNodes.Add(
                topology.nodes.Get(child));
        }

        /*
         * Create reusable Switch.
         */
        SwitchConfig switchConfig;

        switchConfig.portCount =
            segmentNodes.GetN();

        switchConfig.dataRate =
            config.dataRate;

        switchConfig.delay =
            config.delay;

        NetDeviceContainer segmentDevices =
            CreateSwitch(
                segmentNodes,
                switchConfig);

        /*
         * Store segment information.
         */
        NetworkSegment segment;

        segment.nodes =
            segmentNodes;

        segment.devices =
            segmentDevices;

        /*
         * Give every tree segment a different
         * /24 subnet.
         *
         * Example:
         * 172.16.40.0
         * 172.16.41.0
         * 172.16.42.0
         */
        uint32_t subnetNumber =
    topology.segments.size();

uint8_t octet1 =
    (baseSubnetValue >> 24) & 0xFF;

uint8_t octet2 =
    (baseSubnetValue >> 16) & 0xFF;

uint8_t octet3 =
    (baseSubnetValue >> 8) & 0xFF;

uint32_t segmentSubnet =
    (static_cast<uint32_t>(octet1) << 24) |
    (static_cast<uint32_t>(octet2) << 16) |
    (static_cast<uint32_t>(octet3 + subnetNumber) << 8);

segment.networkAddress =
    Ipv4Address(segmentSubnet);

        segment.subnetMask =
            subnetMask;

        topology.segments.push_back(
            segment);

        /*
         * Add segment devices to the overall
         * topology device container.
         */
        for (uint32_t i = 0;
             i < segmentDevices.GetN();
             ++i)
        {
            topology.devices.Add(
                segmentDevices.Get(i));
        }

        /*
         * Configure DHCP for this segment.
         */
        DhcpConfig dhcpConfig;

        dhcpConfig.networkAddress =
            segment.networkAddress;

        dhcpConfig.subnetMask =
            segment.subnetMask;

        uint32_t segmentValue =
            segment.networkAddress.Get();

        dhcpConfig.poolStart =
            Ipv4Address(
                (segmentValue & 0xFFFFFF00) | 10);

        dhcpConfig.poolEnd =
            Ipv4Address(
                (segmentValue & 0xFFFFFF00) | 250);

        InstallDhcp(
            segment.nodes,
            segment.devices,
            dhcpConfig);
    }

    return topology;
}

TopologyInfo
BuildTopology(const TopologyConfig& config)
{
    if (config.topology == "p2p")
    {
        PointToPointConfig p2pConfig;

        p2pConfig.nodeCount = config.nodeCount;

        p2pConfig.connections = {
            {0, 1}
        };

        p2pConfig.dataRate = config.dataRate;
        p2pConfig.delay = config.delay;
        p2pConfig.ipAddress = config.ipAddress;
        p2pConfig.networkBase = config.networkBase;

        return CreatePointToPointTopology(p2pConfig);
    }

    else if (config.topology == "star")
    {
        StarConfig starConfig;

        starConfig.nodeCount = config.nodeCount;

        for (uint32_t i = 1;
             i < config.nodeCount;
             ++i)
        {
            starConfig.connections.push_back({0, i});
        }

        starConfig.dataRate = config.dataRate;
        starConfig.delay = config.delay;
        starConfig.ipAddress = config.ipAddress;
        starConfig.networkBase = config.networkBase;

        return CreateStarTopology(starConfig);
    }

    else if (config.topology == "ring")
    {
        RingConfig ringConfig;

        ringConfig.nodeCount = config.nodeCount;

        for (uint32_t i = 0;
             i < config.nodeCount;
             ++i)
        {
            uint32_t next =
                (i + 1) % config.nodeCount;

            ringConfig.connections.push_back(
                {i, next});
        }

        ringConfig.dataRate = config.dataRate;
        ringConfig.delay = config.delay;
        ringConfig.ipAddress = config.ipAddress;
        ringConfig.networkBase = config.networkBase;

        return CreateRingTopology(ringConfig);
    }

    else if (config.topology == "mesh")
    {
        MeshConfig meshConfig;

        meshConfig.nodeCount = config.nodeCount;

        for (uint32_t i = 0;
             i < config.nodeCount;
             ++i)
        {
            for (uint32_t j = i + 1;
                 j < config.nodeCount;
                 ++j)
            {
                meshConfig.connections.push_back(
                    {i, j});
            }
        }

        meshConfig.dataRate = config.dataRate;
        meshConfig.delay = config.delay;
        meshConfig.ipAddress = config.ipAddress;
        meshConfig.networkBase = config.networkBase;

        return CreateMeshTopology(meshConfig);
    }

    else if (config.topology == "tree")
    {
        TreeConfig treeConfig;

        treeConfig.nodeCount = config.nodeCount;

        treeConfig.depth = 3;
        treeConfig.branchingFactor = 2;

        for (uint32_t child = 1;
             child < config.nodeCount;
             ++child)
        {
            uint32_t parent =
                (child - 1) / treeConfig.branchingFactor;

            treeConfig.connections.push_back(
                {parent, child});
        }

        treeConfig.dataRate = config.dataRate;
        treeConfig.delay = config.delay;
        treeConfig.ipAddress = config.ipAddress;
        treeConfig.networkBase = config.networkBase;

        return CreateTreeTopology(treeConfig);
    }

    NS_FATAL_ERROR(
        "Unsupported topology: "
        << config.topology);

    return TopologyInfo();
}

Ipv4Address
CalculateSubnet(const Ipv4Address& ipAddress,
                const Ipv4Mask& subnetMask)
{
    return Ipv4Address(
        ipAddress.Get() & subnetMask.Get());
}

NetDeviceContainer
CreateSwitch(const NodeContainer& nodes,
             const SwitchConfig& config)
{
    NetDeviceContainer switchDevices;

    if (nodes.GetN() < 2)
    {
        NS_FATAL_ERROR(
            "Switch requires at least 2 nodes.");
    }

    if (config.portCount != nodes.GetN())
    {
        NS_FATAL_ERROR(
            "Switch port count must match the number of nodes.");
    }

    NodeContainer switchNode;
    switchNode.Create(1);

    InternetStackHelper internet;
    internet.Install(switchNode);

    CsmaHelper csma;

    csma.SetChannelAttribute(
        "DataRate",
        StringValue(config.dataRate));

    csma.SetChannelAttribute(
        "Delay",
        StringValue(config.delay));

    BridgeHelper bridge;

    NetDeviceContainer bridgePorts;

    for (uint32_t i = 0;
         i < nodes.GetN();
         ++i)
    {
        NodeContainer pair;

        pair.Add(nodes.Get(i));
        pair.Add(switchNode.Get(0));

        NetDeviceContainer devices =
            csma.Install(pair);

        switchDevices.Add(
            devices.Get(0));

        bridgePorts.Add(
            devices.Get(1));
    }

    bridge.Install(
        switchNode.Get(0),
        bridgePorts);

    return switchDevices;
}

NetDeviceContainer
CreateHub(const NodeContainer& nodes,
          const HubConfig& config)
{
    NetDeviceContainer hubDevices;

    if (nodes.GetN() < 2)
    {
        NS_FATAL_ERROR(
            "Hub requires at least 2 nodes.");
    }

    if (config.portCount != nodes.GetN())
    {
        NS_FATAL_ERROR(
            "Hub port count must match the number of nodes.");
    }

    CsmaHelper csma;

    csma.SetChannelAttribute(
        "DataRate",
        StringValue(config.dataRate));

    csma.SetChannelAttribute(
        "Delay",
        StringValue(config.delay));

    NetDeviceContainer devices =
        csma.Install(nodes);

    hubDevices = devices;

    return hubDevices;
}

TopologyInfo
CreateBusTopology(const BusConfig& config)
{
    TopologyInfo topology;

    if (config.nodeCount < 2)
    {
        NS_FATAL_ERROR(
            "Bus topology requires at least 2 nodes.");
    }

    topology.nodes.Create(config.nodeCount);

    InternetStackHelper internet;
    internet.Install(topology.nodes);

    /*
     * Bus uses the reusable Hub implementation.
     */
    HubConfig hubConfig;

    hubConfig.portCount =
        config.nodeCount;

    hubConfig.dataRate =
        config.dataRate;

    hubConfig.delay =
        config.delay;

    topology.devices =
        CreateHub(
            topology.nodes,
            hubConfig);

    /*
     * Calculate the network from the supplied IP.
     */
    Ipv4Address inputIp(
        config.ipAddress.c_str());

    Ipv4Mask subnetMask(
        "255.255.255.0");

    Ipv4Address subnet =
        CalculateSubnet(
            inputIp,
            subnetMask);

    std::ostringstream subnetStream;

    subnet.Print(subnetStream);

    /*
     * Configure DHCP.
     */
    DhcpConfig dhcpConfig;

    dhcpConfig.networkAddress =
        subnet;

    dhcpConfig.subnetMask =
        subnetMask;

    uint32_t subnetValue =
    subnet.Get();

Ipv4Address poolStart(
    (subnetValue & 0xFFFFFF00) | 10);

Ipv4Address poolEnd(
    (subnetValue & 0xFFFFFF00) | 250);

dhcpConfig.poolStart =
    poolStart;

dhcpConfig.poolEnd =
    poolEnd;

    InstallDhcp(
        topology.nodes,
        topology.devices,
        dhcpConfig);

    return topology;
}

ApplicationContainer
InstallDhcp(const NodeContainer& nodes,
            const NetDeviceContainer& devices,
            const DhcpConfig& config)
{
    if (nodes.GetN() < 2)
    {
        NS_FATAL_ERROR(
            "DHCP requires at least 2 nodes.");
    }

    if (devices.GetN() < nodes.GetN())
    {
        NS_FATAL_ERROR(
            "DHCP requires at least one device per node.");
    }

    DhcpHelper dhcp;

    /*
     * Find the NetDevice belonging to the DHCP server node.
     */
    Ptr<Node> serverNode = nodes.Get(0);

    Ptr<NetDevice> serverDevice = nullptr;

    for (uint32_t i = 0;
         i < devices.GetN();
         ++i)
    {
        if (devices.Get(i)->GetNode() == serverNode)
        {
            serverDevice = devices.Get(i);
            break;
        }
    }

    if (serverDevice == nullptr)
    {
        NS_FATAL_ERROR(
            "Could not find DHCP server device.");
    }

    /*
     * Install DHCP server.
     *
     * Server address is outside the dynamic pool.
     */
    Ipv4Address serverAddress(
        config.networkAddress.Get() + 1);

    ApplicationContainer server =
        dhcp.InstallDhcpServer(
            serverDevice,
            serverAddress,
            config.networkAddress,
            config.subnetMask,
            config.poolStart,
            config.poolEnd);

    /*
     * Install DHCP clients.
     */
    ApplicationContainer clients;

    for (uint32_t i = 1;
         i < nodes.GetN();
         ++i)
    {
        Ptr<Node> clientNode =
            nodes.Get(i);

        Ptr<NetDevice> clientDevice = nullptr;

        for (uint32_t j = 0;
             j < devices.GetN();
             ++j)
        {
            if (devices.Get(j)->GetNode() ==
                clientNode)
            {
                clientDevice =
                    devices.Get(j);

                break;
            }
        }

        if (clientDevice == nullptr)
        {
            NS_FATAL_ERROR(
                "Could not find DHCP client device.");
        }

        clients.Add(
            dhcp.InstallDhcpClient(
                clientDevice));
    }

    /*
     * IMPORTANT:
     * Start the server before the clients.
     */
    server.Start(
        Seconds(0.0));

    clients.Start(
        Seconds(1.0));

    return clients;
}

} // namespace ns3
