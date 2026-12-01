// === zt-policy-engine.cc ===

#include "zt-policy-engine.h"
#include "zt-identity-registry.h"
#include "zt-hash-utils.h"
#include "zt-logger.h"
#include <algorithm>

#include <ns3/log.h>
#include <sstream>
#include <ctime>
#include <iostream>

// Crypto++
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cryptopp/pssr.h>
#include <cryptopp/sha.h>

namespace ns3 {

NS_LOG_COMPONENT_DEFINE("ZtPolicyEngine");
NS_OBJECT_ENSURE_REGISTERED(ZtPolicyEngine);


// ===================== TypeId =====================

TypeId
ZtPolicyEngine::GetTypeId()
{
  static TypeId tid = TypeId("ZtPolicyEngine")
    .SetParent<Object>()
    .SetGroupName("ZeroTrust")
    .AddConstructor<ZtPolicyEngine>()
    .AddTraceSource(
        "PolicyDecision",
        "Fires when a final micro-segmentation policy decision is made.",
        MakeTraceSourceAccessor(
            &ZtPolicyEngine::m_policyDecisionTrace),
        "ns3::ZtPolicyEngine::PolicyDecisionTracedCallback");

  return tid;
}


// ===================== Constructor =====================

ZtPolicyEngine::ZtPolicyEngine()
  : m_policyVersion(0)
{
}


// ===================== Destructor =====================

ZtPolicyEngine::~ZtPolicyEngine()
{
}


// ===================== BASIC AUTH =====================

void
ZtPolicyEngine::AddAuthorized(
    uint32_t nodeId,
    const std::string& role)
{
  authTable[nodeId] = role;
}


bool
ZtPolicyEngine::Authorize(
    uint32_t nodeId,
    const std::string& role)
{
  return authTable.find(nodeId) != authTable.end() &&
         authTable[nodeId] == role;
}


// ===================== CERTIFICATE =====================

void
ZtPolicyEngine::SetCaPublicKey(RSA::PublicKey pub)
{
  caPublicKey = pub;
}


void
ZtPolicyEngine::Revoke(uint32_t nodeId)
{
  revoke.insert(nodeId);
}


bool
ZtPolicyEngine::AuthorizeWithCert(
    uint32_t nodeId,
    const std::string& role,
    const std::string& certStr)
{
  if (revoke.find(nodeId) != revoke.end())
  {
    NS_LOG_UNCOND(
        "ZT-CERT: Node "
        << nodeId
        << " is revoked");

    return false;
  }

  std::string content;
  std::string sig;

  size_t sigPos = certStr.find("|SIG:");

  if (sigPos == std::string::npos)
  {
    return false;
  }

  content = certStr.substr(0, sigPos);
  sig = certStr.substr(sigPos + 5);

  std::string decodedSig;

  CryptoPP::StringSource(
      sig,
      true,
      new CryptoPP::Base64Decoder(
          new CryptoPP::StringSink(decodedSig)));


  CryptoPP::RSASS<
      CryptoPP::PSSR,
      CryptoPP::SHA1
  >::Verifier verifier(caPublicKey);


  bool valid = false;

  CryptoPP::StringSource(
      decodedSig + content,
      true,
      new CryptoPP::SignatureVerificationFilter(
          verifier,
          new CryptoPP::ArraySink(
              (byte*)&valid,
              sizeof(valid)),
          CryptoPP::SignatureVerificationFilter::PUT_RESULT |
          CryptoPP::SignatureVerificationFilter::SIGNATURE_AT_BEGIN));


  if (!valid)
  {
    NS_LOG_UNCOND(
        "ZT-CERT: Signature invalid");

    return false;
  }


  std::istringstream ss(content);

  std::string token;

  uint32_t idParsed = 0;

  std::string roleParsed;

  time_t expiry = 0;


  while (std::getline(ss, token, '|'))
  {
    if (token.find("ID:") == 0)
    {
      idParsed =
          std::stoul(token.substr(3));
    }
    else if (token.find("ROLE:") == 0)
    {
      roleParsed =
          token.substr(5);
    }
    else if (token.find("EXP:") == 0)
    {
      expiry =
          std::stol(token.substr(4));
    }
  }


  if (idParsed != nodeId ||
      roleParsed != role)
  {
    NS_LOG_UNCOND(
        "ZT-CERT: Identity mismatch");

    return false;
  }


  if (std::time(nullptr) > expiry)
  {
    NS_LOG_UNCOND(
        "ZT-CERT: Certificate expired");

    return false;
  }


  return true;
}


// ===================== MICRO-SEGMENTATION =====================

void
ZtPolicyEngine::AddRolePolicyRule(
    const RolePolicyRule& rule)
{
  m_rules.push_back(rule);

  m_policyVersion++;


  std::cout
      << "[POLICY] Rule Added. Version: "
      << m_policyVersion
      << "\n";
}


bool
ZtPolicyEngine::IsWithinTime(
    uint32_t startHour,
    uint32_t endHour)
{
  uint64_t simulationSeconds =
      static_cast<uint64_t>(Simulator::Now().GetSeconds());

  uint32_t hour =
      static_cast<uint32_t>((simulationSeconds / 3600) % 24);


  return (
      hour >= startHour &&
      hour < endHour);
}


uint32_t
ZtPolicyEngine::GetBehaviorState(
    uint32_t nodeId,
    uint32_t windowSeconds)
{
    Time now = Simulator::Now();
    Time window = Seconds(windowSeconds);

    auto& history = m_transferHistory[nodeId];

    history.erase(
        std::remove_if(
            history.begin(),
            history.end(),
            [&](Time timestamp)
            {
                return (now - timestamp) > window;
            }),
        history.end());

    return static_cast<uint32_t>(history.size());
}

// ===================== POLICY EVALUATION =====================

bool
ZtPolicyEngine::EvaluateMicroSegmentation(
    Ptr<Node> srcNode,
    Ptr<Node> dstNode,
    const std::string& action)
{
  /*
   * --------------------------------------------------------
   * Validate node pointers
   * --------------------------------------------------------
   */

  if (!srcNode || !dstNode)
  {
    std::cout
        << "[MICRO-SEG] Invalid Node Pointer\n";

    return false;
  }


  /*
   * --------------------------------------------------------
   * Create trace identifier
   * --------------------------------------------------------
   *
   * The trace ID correlates all events generated
   * during this policy evaluation.
   */

  std::string traceId =
      "ZT-"
      + std::to_string(srcNode->GetId())
      + "-"
      + std::to_string(dstNode->GetId())
      + "-"
      + action;


  /*
   * Trace: evaluation started
   */

  ZtLogger::LogTrace(
      traceId,
      "POLICY_EVALUATION",
      "START");


  /*
   * --------------------------------------------------------
   * Retrieve identities and roles
   * --------------------------------------------------------
   */

  IdentityRegistry& registry =
      IdentityRegistry::GetInstance();


  std::string Hs =
      registry.GetIdentityHash(srcNode);

  std::string Hd =
      registry.GetIdentityHash(dstNode);


  std::string srcRole =
      registry.GetRole(srcNode);

  std::string dstRole =
      registry.GetRole(dstNode);


  uint32_t nodeId =
      srcNode->GetId();


  /*
   * Trace: identity information obtained
   */

  ZtLogger::LogTrace(
      traceId,
      "IDENTITY_RESOLUTION",
      "SRC_ROLE=" + srcRole +
      " DST_ROLE=" + dstRole);


  /*
   * --------------------------------------------------------
   * Current time
   * --------------------------------------------------------
   */

  Time now = Simulator::Now();

  uint64_t simulationSeconds =
      static_cast<uint64_t>(now.GetSeconds());

  uint32_t currentHour =
      static_cast<uint32_t>((simulationSeconds / 3600) % 24);


  /*
   * --------------------------------------------------------
   * Evaluate configured policy rules
   * --------------------------------------------------------
   */

  for (const auto& rule : m_rules)
  {
    /*
     * Check whether source role, destination role,
     * and requested action match.
     */

    if (rule.srcRole == srcRole &&
        rule.dstRole == dstRole &&
        (rule.action == action ||
         rule.action == "*"))
    {
      /*
       * Policy rule matched.
       */

      ZtLogger::IncrementPolicyMatch();


      ZtLogger::LogTrace(
          traceId,
          "POLICY_MATCH",
          "ROLE_AND_ACTION_MATCHED");


      /*
       * ------------------------------------------------------
       * Time-based policy check
       * ------------------------------------------------------
       */

      if (!IsWithinTime(
              rule.startHour,
              rule.endHour))
      {
        ZtLogger::LogTrace(
            traceId,
            "TIME_CHECK",
            "OUTSIDE_ALLOWED_WINDOW");

        continue;
      }


      ZtLogger::LogTrace(
          traceId,
          "TIME_CHECK",
          "WITHIN_ALLOWED_WINDOW");


      /*
       * ------------------------------------------------------
       * Behavioral analysis
       * ------------------------------------------------------
       */

      uint32_t transferCount =
          GetBehaviorState(
              nodeId,
              rule.windowSeconds);


      uint32_t behaviorState =
          (transferCount < rule.maxTransfers)
          ? 0
          : 1;


      ZtLogger::LogTrace(
          traceId,
          "BEHAVIOR_CHECK",
          "TRANSFER_COUNT="
          + std::to_string(transferCount)
          + " MAX="
          + std::to_string(rule.maxTransfers)
          + " STATE="
          + std::to_string(behaviorState));


      /*
       * ------------------------------------------------------
       * Generate deterministic security state hash
       * ------------------------------------------------------
       */

      std::string S =
          Hs +
          Hd +
          action +
          std::to_string(currentHour) +
          rule.srcRole +
          rule.dstRole +
          std::to_string(behaviorState);


      std::string Psi =
          ns3::ComputeSha256(S);


      std::cout
          << "[MICRO-SEG] Ψ: "
          << Psi
          << "\n";


      /*
       * ------------------------------------------------------
       * ALLOW decision
       * ------------------------------------------------------
       */

      if (behaviorState == 0 &&
          rule.effect == ALLOW)
      {
        if (action == "TRANSFER" ||
            action == "WITHDRAW"||
            action=="VIDEO_STREAM")
        {
          m_transferHistory[nodeId]
              .push_back(now);
        }


        bool decision = true;


        ZtLogger::LogTrace(
            traceId,
            "POLICY_DECISION",
            "ALLOW");

        m_policyDecisionTrace(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            decision);

        ZtLogger::LogPolicyDecision(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            decision);


        return decision;
      }


      /*
       * ------------------------------------------------------
       * Explicit DENY rule
       * ------------------------------------------------------
       */

      if (rule.effect == DENY)
      {
        bool decision = false;


        ZtLogger::LogTrace(
            traceId,
            "POLICY_DECISION",
            "DENY_EXPLICIT_RULE");

        m_policyDecisionTrace(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            decision);

        ZtLogger::LogPolicyDecision(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            decision);


        return decision;
      }


      /*
       * ------------------------------------------------------
       * Behavioral violation
       * ------------------------------------------------------
       */

      if (behaviorState != 0)
      {
        ZtLogger::LogTrace(
            traceId,
            "POLICY_DECISION",
            "DENY_BEHAVIOR_VIOLATION");

        m_policyDecisionTrace(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            false);

        ZtLogger::LogPolicyDecision(
            srcNode->GetId(),
            dstNode->GetId(),
            action,
            false);


        return false;
      }
    }
  }


  /*
   * --------------------------------------------------------
   * Default DENY
   * --------------------------------------------------------
   */

  ZtLogger::IncrementDefaultDeny();


  ZtLogger::LogTrace(
      traceId,
      "POLICY_DECISION",
      "DENY_DEFAULT_LEAST_PRIVILEGE");


  std::cout
      << "[MICRO-SEG] Default DENY (Least Privilege)\n";


  bool decision = false;

  m_policyDecisionTrace(
      srcNode->GetId(),
      dstNode->GetId(),
      action,
      decision);

  ZtLogger::LogPolicyDecision(
      srcNode->GetId(),
      dstNode->GetId(),
      action,
      decision);


  return decision;
}


// ===================== POLICY INTEGRITY =====================

uint32_t
ZtPolicyEngine::GetPolicyVersion() const
{
  return m_policyVersion;
}


std::string
ZtPolicyEngine::GetPolicyIntegrityHash() const
{
  std::stringstream ss;


  ss << m_policyVersion;


  for (const auto& rule : m_rules)
  {
    ss << rule.srcRole
       << rule.dstRole
       << rule.action
       << rule.startHour
       << rule.endHour
       << rule.windowSeconds
       << rule.maxTransfers
       << rule.effect;
  }


  return ns3::ComputeSha256(
      ss.str());
}

} // namespace ns3
