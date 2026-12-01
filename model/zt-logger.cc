#include "zt-logger.h"

#include <ns3/core-module.h>

#include <sstream>
#include <iomanip>
#include <ctime>
#include <map>
#include <fstream>
#include <iostream>
#include <filesystem>

using namespace ns3;


// ==========================================================
// Static Variables
// ==========================================================

/// Controls timestamp display.
bool ZtLogger::timestampsEnabled = true;

/// Persistent security log file stream.
std::ofstream ZtLogger::logFile;

/// Total number of policy evaluations.
uint32_t ZtLogger::totalPolicyEvaluations = 0;

/// Total number of allowed policy decisions.
uint32_t ZtLogger::allowedFlows = 0;

/// Total number of denied policy decisions.
uint32_t ZtLogger::deniedFlows = 0;

/// Total number of policy matches.
uint32_t ZtLogger::policyMatches = 0;

/// Total number of default-deny decisions.
uint32_t ZtLogger::defaultDenies = 0;

/// Statistics for each requested action.
std::map<std::string, uint32_t>
ZtLogger::actionStatistics;

/// Total number of trace events.
uint32_t ZtLogger::totalTraceEvents = 0;


// ==========================================================
// Timestamp Control
// ==========================================================

void
ZtLogger::EnableTimestamps(bool enable)
{
  timestampsEnabled = enable;
}


// ==========================================================
// General Logging
// ==========================================================

void
ZtLogger::Log(const std::string &tag,
              const std::string &message)
{
  std::ostringstream output;

  /*
   * Add timestamp if enabled.
   */
  if (timestampsEnabled)
  {
    std::time_t now = std::time(nullptr);
    std::tm *lt = std::localtime(&now);

    output << "["
           << std::put_time(lt, "%H:%M:%S")
           << "] ";
  }

  /*
   * Construct final log message.
   */
  output << "["
         << tag
         << "] "
         << message;

  std::string logMessage = output.str();


  /*
   * --------------------------------------------------------
   * Console output
   * --------------------------------------------------------
   */
  NS_LOG_UNCOND(logMessage);


  /*
   * --------------------------------------------------------
   * Open persistent security log file
   * --------------------------------------------------------
   *
   * Open the file only once.
   * Append mode preserves previous events.
   */
  if (!logFile.is_open())
  {
    std::filesystem::create_directories("logs");

    logFile.open(
        "logs/zt-security.log",
        std::ios::app);
  }


  /*
   * --------------------------------------------------------
   * Write event to file
   * --------------------------------------------------------
   *
   * Use newline instead of std::endl to avoid
   * flushing the stream after every event.
   */
  if (logFile.is_open())
  {
    logFile << logMessage << '\n';
  }
}


// ==========================================================
// Certificate Logging
// ==========================================================

void
ZtLogger::LogCertIssued(
    uint32_t nodeId,
    const std::string &role,
    time_t expiry)
{
  std::ostringstream msg;

  msg << "Issued certificate to Node "
      << nodeId
      << " | Role: "
      << role
      << " | Expiry: "
      << expiry;

  Log("ZT-CERT", msg.str());
}


void
ZtLogger::LogCertValidationResult(
    uint32_t nodeId,
    bool valid)
{
  Log(
      "ZT-CERT",
      "Validation for Node "
      + std::to_string(nodeId)
      + (valid ? ": VALID" : ": INVALID"));
}


void
ZtLogger::LogCertRevoked(uint32_t nodeId)
{
  Log(
      "ZT-CERT",
      "Node "
      + std::to_string(nodeId)
      + " certificate revoked");
}


void
ZtLogger::LogCertRejected(
    const std::string &reason)
{
  Log(
      "ZT-CERT",
      "Certificate rejected: "
      + reason);
}


// ==========================================================
// Encryption / Decryption Logging
// ==========================================================

void
ZtLogger::LogEncryption(
    const std::string &payload,
    const std::string &ivHex)
{
  Log(
      "ZT-ENC",
      "Payload encrypted | IV: "
      + ivHex
      + " | Data: "
      + payload);
}


void
ZtLogger::LogDecryption(
    const std::string &payload)
{
  Log(
      "ZT-DEC",
      "Decrypted Payload: "
      + payload);
}


void
ZtLogger::LogDecryptionFailure()
{
  Log(
      "ZT-DEC",
      "Decryption failed: Invalid session or corrupt data");
}


// ==========================================================
// Zero Trust Policy Logging
// ==========================================================

void
ZtLogger::LogPolicyDecision(
    uint32_t srcNode,
    uint32_t dstNode,
    const std::string &action,
    bool allowed)
{
  std::ostringstream msg;

  /*
   * Construct policy decision event.
   */
  msg << "SRC="
      << srcNode
      << " DST="
      << dstNode
      << " ACTION="
      << action
      << " RESULT="
      << (allowed ? "ALLOW" : "DENY");


  /*
   * Update total policy evaluations.
   */
  ++totalPolicyEvaluations;


  /*
   * Update ALLOW / DENY counters.
   */
  if (allowed)
  {
    ++allowedFlows;
  }
  else
  {
    ++deniedFlows;
  }


  /*
   * Update action statistics.
   */
  ++actionStatistics[action];


  /*
   * Write policy event.
   */
  Log("ZT-POLICY", msg.str());
}


// ==========================================================
// Zero Trust Trace Logging
// ==========================================================

void
ZtLogger::LogTrace(
    const std::string &traceId,
    const std::string &event,
    const std::string &details)
{
  std::ostringstream msg;

  /*
   * Construct trace event.
   */
  msg << "TRACE_ID="
      << traceId
      << " EVENT="
      << event
      << " DETAILS="
      << details;


  /*
   * Update trace-event counter.
   */
  ++totalTraceEvents;


  /*
   * Write trace event through common logging
   * infrastructure.
   */
  Log("ZT-TRACE", msg.str());
}


// ==========================================================
// Policy Metrics
// ==========================================================

void
ZtLogger::IncrementPolicyMatch()
{
  ++policyMatches;
}


void
ZtLogger::IncrementDefaultDeny()
{
  ++defaultDenies;
}


// ==========================================================
// Security Summary
// ==========================================================

void
ZtLogger::PrintSecuritySummary()
{
  double allowRate = 0.0;
  double denyRate = 0.0;


  /*
   * Calculate ALLOW / DENY percentages.
   */
  if (totalPolicyEvaluations > 0)
  {
    allowRate =
        (100.0 * allowedFlows)
        / totalPolicyEvaluations;

    denyRate =
        (100.0 * deniedFlows)
        / totalPolicyEvaluations;
  }


  /*
   * --------------------------------------------------------
   * Print report
   * --------------------------------------------------------
   */

  std::cout
      << "\n=========================================\n";

  std::cout
      << "      ZERO TRUST OBSERVABILITY REPORT\n";

  std::cout
      << "=========================================\n";


  std::cout
      << "Total Policy Evaluations : "
      << totalPolicyEvaluations
      << "\n";


  std::cout
      << "Policy Matches           : "
      << policyMatches
      << "\n";


  std::cout
      << "Default Denies           : "
      << defaultDenies
      << "\n";


  std::cout
      << "Trace Events             : "
      << totalTraceEvents
      << "\n\n";


  std::cout
      << "Allowed Flows            : "
      << allowedFlows
      << "\n";


  std::cout
      << "Denied Flows             : "
      << deniedFlows
      << "\n\n";


  std::cout
      << std::fixed
      << std::setprecision(2);


  std::cout
      << "Allow Rate               : "
      << allowRate
      << " %\n";


  std::cout
      << "Deny Rate                : "
      << denyRate
      << " %\n\n";


  /*
   * --------------------------------------------------------
   * Action Statistics
   * --------------------------------------------------------
   */

  std::cout
      << "Action Statistics\n";

  std::cout
      << "-----------------------------------------\n";


  for (const auto &action : actionStatistics)
  {
    std::cout
        << std::setw(25)
        << std::left
        << action.first
        << ": "
        << action.second
        << "\n";
  }


  /*
   * --------------------------------------------------------
   * Log file information
   * --------------------------------------------------------
   */

  std::cout
      << "=========================================\n";

  std::cout
      << "Security logs exported to: "
      << "logs/zt-security.log\n";
}
