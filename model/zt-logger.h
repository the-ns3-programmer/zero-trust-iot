#ifndef ZT_LOGGER_H
#define ZT_LOGGER_H

#include <string>
#include <ctime>
#include <cstdint>
#include <map>
#include <fstream>

/**
 * \class ZtLogger
 * \brief Logging and tracing utility for Zero Trust simulation modules.
 *
 * Provides logging functions for:
 * - General security events
 * - Certificate events
 * - Encryption/decryption events
 * - Zero Trust policy decisions
 * - Zero Trust trace events
 *
 * Supports:
 * - Console logging
 * - File-based security logging
 * - Security metrics
 * - Trace event counting
 */
class ZtLogger
{
public:

  /**
   * \brief Enables or disables timestamp logging.
   *
   * \param enable True to include timestamps in logs.
   */
  static void EnableTimestamps(bool enable);


  /**
   * \brief Logs a general security event.
   *
   * The event is written to both the NS-3 console and
   * the Zero Trust security log file.
   *
   * \param tag Event category.
   * \param message Event message.
   */
  static void Log(const std::string &tag,
                  const std::string &message);


  /**
   * \brief Logs a certificate issuance event.
   *
   * \param nodeId ID of the node receiving the certificate.
   * \param role Assigned role.
   * \param expiry Certificate expiry time.
   */
  static void LogCertIssued(uint32_t nodeId,
                            const std::string &role,
                            time_t expiry);


  /**
   * \brief Logs the result of certificate validation.
   *
   * \param nodeId Node whose certificate was validated.
   * \param valid Whether the certificate is valid.
   */
  static void LogCertValidationResult(uint32_t nodeId,
                                      bool valid);


  /**
   * \brief Logs a certificate revocation event.
   *
   * \param nodeId ID of the revoked node.
   */
  static void LogCertRevoked(uint32_t nodeId);


  /**
   * \brief Logs a rejected certificate attempt.
   *
   * \param reason Reason for rejection.
   */
  static void LogCertRejected(const std::string &reason);


  /**
   * \brief Logs an encryption event.
   *
   * \param payload Encrypted payload.
   * \param ivHex Initialization Vector in hexadecimal format.
   */
  static void LogEncryption(const std::string &payload,
                            const std::string &ivHex);


  /**
   * \brief Logs a successful decryption event.
   *
   * \param payload Decrypted payload.
   */
  static void LogDecryption(const std::string &payload);


  /**
   * \brief Logs a decryption failure event.
   */
  static void LogDecryptionFailure();


  /**
   * \brief Logs the result of a Zero Trust policy decision.
   *
   * \param srcNode Source node ID.
   * \param dstNode Destination node ID.
   * \param action Requested action.
   * \param allowed Final policy decision.
   */
  static void LogPolicyDecision(
      uint32_t srcNode,
      uint32_t dstNode,
      const std::string &action,
      bool allowed);


  /**
   * \brief Logs a Zero Trust trace event.
   *
   * A trace represents an individual security-related operation
   * that can later be correlated with other events.
   *
   * \param traceId Identifier used to correlate events.
   * \param event Name of the trace event.
   * \param details Additional event information.
   */
  static void LogTrace(
      const std::string &traceId,
      const std::string &event,
      const std::string &details);


  /**
   * \brief Increments the number of policy matches.
   */
  static void IncrementPolicyMatch();


  /**
   * \brief Increments the number of default-deny decisions.
   */
  static void IncrementDefaultDeny();


  /**
   * \brief Prints the collected Zero Trust security metrics.
   */
  static void PrintSecuritySummary();


private:

  /// Controls whether timestamps are included in logs.
  static bool timestampsEnabled;


  /// Total number of policy evaluations.
  static uint32_t totalPolicyEvaluations;


  /// Total number of allowed policy decisions.
  static uint32_t allowedFlows;


  /// Total number of denied policy decisions.
  static uint32_t deniedFlows;


  /// Number of requests matching configured policies.
  static uint32_t policyMatches;


  /// Number of requests denied by the default least-privilege rule.
  static uint32_t defaultDenies;


  /// Number of occurrences of each requested action.
  static std::map<std::string, uint32_t> actionStatistics;


  /// Number of trace events generated.
  static uint32_t totalTraceEvents;
  /// Persistent stream for the security log file.
  static std::ofstream logFile;
};

#endif // ZT_LOGGER_H
