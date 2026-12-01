#include "ns3/core-module.h"
#include "ns3/network-module.h"

#include "ns3/zt-policy-engine.h"
#include "ns3/zt-identity-registry.h"
#include "ns3/zt-logger.h"

using namespace ns3;

// ==========================================================
// Native ns-3 Policy Decision Trace Callback
// ==========================================================

void
PolicyDecisionCallback(
    uint32_t srcNodeId,
    uint32_t dstNodeId,
    std::string action,
    bool decision)
{
  std::cout
      << "[POLICY TRACE] SRC="
      << srcNodeId
      << " DST="
      << dstNodeId
      << " ACTION="
      << action
      << " DECISION="
      << (decision ? "ALLOW" : "DENY")
      << std::endl;
}

// ==========================================================
// Main
// ==========================================================

int
main(int argc, char *argv[])
{
  NodeContainer nodes;
  nodes.Create(3);

  // ==========================================================
  // IoT Devices
  // ==========================================================

  Ptr<Node> smartCamera = nodes.Get(0);
  Ptr<Node> edgeGateway = nodes.Get(1);
  Ptr<Node> maintenanceLaptop = nodes.Get(2);

  IdentityRegistry& registry = IdentityRegistry::GetInstance();

  registry.RegisterNode(smartCamera, "SmartCamera");
  registry.RegisterNode(edgeGateway, "EdgeGateway");
  registry.RegisterNode(maintenanceLaptop, "MaintenanceLaptop");

  Ptr<ZtPolicyEngine> engine = CreateObject<ZtPolicyEngine>();

  // ==========================================================
  // Connect Native ns-3 Policy Decision Trace
  // ==========================================================

  engine->TraceConnectWithoutContext(
      "PolicyDecision",
      MakeCallback(&PolicyDecisionCallback));

  // ==========================================================
  // Policy 1 : Smart Camera can stream video to Edge Gateway
  // ==========================================================

  ZtPolicyEngine::RolePolicyRule streamRule;

  streamRule.srcRole = "SmartCamera";
  streamRule.dstRole = "EdgeGateway";
  streamRule.action = "VIDEO_STREAM";
  streamRule.startHour = 0;
  streamRule.endHour = 24;
  streamRule.windowSeconds = 30;
  streamRule.maxTransfers = 5;
  streamRule.effect = ZtPolicyEngine::ALLOW;

  engine->AddRolePolicyRule(streamRule);

  // ==========================================================
  // Policy 2 : Maintenance Laptop can update firmware only
  //            during maintenance window
  // ==========================================================

  ZtPolicyEngine::RolePolicyRule updateRule;

  updateRule.srcRole = "MaintenanceLaptop";
  updateRule.dstRole = "EdgeGateway";
  updateRule.action = "FIRMWARE_UPDATE";
  updateRule.startHour = 2;
  updateRule.endHour = 4;
  updateRule.windowSeconds = 60;
  updateRule.maxTransfers = 2;
  updateRule.effect = ZtPolicyEngine::ALLOW;

  engine->AddRolePolicyRule(updateRule);

  // ==========================================================
  // Demo Header
  // ==========================================================

  std::cout << "\n==========================================\n";
  std::cout << " ZERO TRUST IoT LIBRARY DEMO\n";
  std::cout << "==========================================\n";

  // ==========================================================
  // Scenario 1 : Repeated legitimate video streaming requests
  // ==========================================================

  std::cout << "\n--- Smart Camera Video Streaming ---\n";

  for (int i = 1; i <= 7; ++i)
  {
    bool decision = engine->EvaluateMicroSegmentation(
        smartCamera,
        edgeGateway,
        "VIDEO_STREAM");

    std::cout
        << "Request " << i
        << " : Smart Camera VIDEO_STREAM -> "
        << (decision ? "ALLOW" : "DENY")
        << "\n";
  }

  // ==========================================================
  // Scenario 2 : Firmware update request
  // ==========================================================

  std::cout << "\n--- Maintenance Firmware Update ---\n";

  bool firmwareDecision = engine->EvaluateMicroSegmentation(
      maintenanceLaptop,
      edgeGateway,
      "FIRMWARE_UPDATE");

  std::cout
      << "Maintenance Laptop FIRMWARE_UPDATE -> "
      << (firmwareDecision ? "ALLOW" : "DENY")
      << "\n";

  // ==========================================================
  // Scenario 3 : Unauthorized reboot attempt
  // ==========================================================

  std::cout << "\n--- Unauthorized Reboot Attempts ---\n";

  for (int i = 1; i <= 3; ++i)
  {
    bool decision = engine->EvaluateMicroSegmentation(
        smartCamera,
        edgeGateway,
        "REBOOT");

    std::cout
        << "Request " << i
        << " : Smart Camera REBOOT -> "
        << (decision ? "ALLOW" : "DENY")
        << "\n";
  }

  // ==========================================================
  // Scenario 4 : Unauthorized configuration update
  // ==========================================================

  std::cout << "\n--- Unauthorized Configuration Update ---\n";

  bool configDecision = engine->EvaluateMicroSegmentation(
      smartCamera,
      edgeGateway,
      "CONFIG_UPDATE");

  std::cout
      << "Smart Camera CONFIG_UPDATE -> "
      << (configDecision ? "ALLOW" : "DENY")
      << "\n";

  // ==========================================================
  // Scenario 5 : Unauthorized sensor access
  // ==========================================================

  std::cout << "\n--- Unauthorized Sensor Access ---\n";

  bool sensorDecision = engine->EvaluateMicroSegmentation(
      maintenanceLaptop,
      edgeGateway,
      "READ_SENSOR");

  std::cout
      << "Maintenance Laptop READ_SENSOR -> "
      << (sensorDecision ? "ALLOW" : "DENY")
      << "\n";

  // ==========================================================
  // Demo Completion
  // ==========================================================

  std::cout << "\nDemo Completed Successfully.\n";

  // ==========================================================
  // Print Observability Metrics
  // ==========================================================

  ZtLogger::PrintSecuritySummary();

  return 0;
}
