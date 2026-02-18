// ==========================================================================
//  Sentinel EDR — MainWindow.xaml.cs
//  Real-time Windows Security Event monitoring + Agentic AI threat analysis
//  Target: .NET 8.0  |  WPF  |  Google Gemini API
// ==========================================================================
//
//  ARCHITECTURE OVERVIEW
//  ─────────────────────
//  1. EventLogWatcher   → Subscribes to Windows Security log (Event 4625)
//  2. Agentic AI Engine → Sends log to Gemini, parses tool-call requests,
//                          executes mock tools, returns final verdict
//  3. WPF Dispatcher    → Marshals all UI updates to the main thread
//
//  INTERVIEW NOTES on EventLogWatcher
//  ───────────────────────────────────
//  • EventLogWatcher uses the Windows Event Log API under the hood via
//    a push-based subscription (not polling).  The OS kernel fires a
//    callback whenever a new event matching your query arrives.
//  • The query uses XPath on the structured XML that every Windows event
//    contains.  "*[System[EventID=4625]]" selects only failed logons.
//  • EventRecordWritten fires on a ThreadPool thread, so you MUST use
//    Dispatcher.Invoke / InvokeAsync to touch WPF controls.
//  • Always call watcher.Enabled = false and Dispose() on shutdown,
//    otherwise the subscription leaks a kernel handle.
// ==========================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace SentinelEDR
{
    public partial class MainWindow : Window
    {
        // ==================================================================
        //  CONSTANTS & CONFIGURATION
        // ==================================================================

        private const string API_KEY = "AIzaSyBZAg-9smyO9Lp8BXw2SOH4m7b0tguC6AE";

        private const string GEMINI_ENDPOINT =
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest";

        private const string SECURITY_EVENT_QUERY =
            "*[System[EventID=4625]]";

        // ==================================================================
        //  FIELDS
        // ==================================================================

        private EventLogWatcher? _eventLogWatcher;

        private readonly HttpClient _httpClient = new()
        {
            Timeout = TimeSpan.FromSeconds(30)
        };

        private int _eventCount;
        private bool _isCompromised;
        private bool _autoEradicateEnabled;
        private string? _lastDetectedIp;
        private int _blockedIpCount;
        private int _threatCount;

        // ==================================================================
        //  MODULE 2 — NETWORK MAP (embedded in main window)
        // ==================================================================

        private const double CENTER_NODE_SIZE = 36;
        private const double SATELLITE_NODE_SIZE = 20;
        private const double ORBIT_RADIUS = 120;

        private static readonly SolidColorBrush MapBrushBlue      = new(Color.FromRgb(0x44, 0x88, 0xFF));
        private static readonly SolidColorBrush MapBrushGreen     = new(Color.FromRgb(0x2E, 0xD5, 0x73));
        private static readonly SolidColorBrush MapBrushRed       = new(Color.FromRgb(0xFF, 0x47, 0x57));
        private static readonly SolidColorBrush MapBrushEdgeSafe  = new(Color.FromArgb(0x80, 0x2E, 0xD5, 0x73));
        private static readonly SolidColorBrush MapBrushEdgeBad   = new(Color.FromArgb(0x80, 0xFF, 0x47, 0x57));
        private static readonly SolidColorBrush MapBrushLabel     = new(Color.FromRgb(0x8B, 0x94, 0x9E));
        private static readonly SolidColorBrush MapBrushBlueGlow  = new(Color.FromArgb(0x40, 0x44, 0x88, 0xFF));

        private double _mapCenterX;
        private double _mapCenterY;
        private int _mapNodeCount;
        private readonly Dictionary<string, Ellipse> _mapNodes = new();
        private Ellipse? _mapCenterNode;

        // ==================================================================
        //  MODULE 3 — WAR ROOM (Gamification Engine)
        // ==================================================================

        private bool _gamifiedModeEnabled;
        private int _score;
        private DateTime? _threatDetectedAt;
        private string? _pendingThreatIp;
        private bool _pendingThreatIsMalicious;
        private DispatcherTimer? _gamificationTimer;
        private int _countdownSeconds;

        // ==================================================================
        //  CONSTRUCTOR
        // ==================================================================

        public MainWindow()
        {
            InitializeComponent();

            _gamificationTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            _gamificationTimer.Tick += GamificationTimer_Tick;

            AddLogEntry("SYSTEM", "Sentinel EDR initialised. Ready to monitor.", false);
            AddLogEntry("INFO", "Press 'Start Monitoring' to subscribe to Security Event 4625 (Failed Logon).", false);
            AddLogEntry("INFO", "Press 'Simulate Attack' to inject a fake failed-logon event for AI analysis.", false);
        }

        // ==================================================================
        //  UI HELPERS
        // ==================================================================

        private void AddLogEntry(string tag, string message, bool isCritical)
        {
            Dispatcher.InvokeAsync(() =>
            {
                string timestamp = DateTime.Now.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
                string line = $"[{timestamp}]  [{tag}]  {message}";

                EventFeedList.Items.Add(line);
                _eventCount++;
                EventCountText.Text = _eventCount.ToString();

                EventFeedList.ScrollIntoView(EventFeedList.Items[^1]);

                if (isCritical && !_isCompromised)
                {
                    SetCompromisedStatus();
                }
            });
        }

        private void SetCompromisedStatus()
        {
            _isCompromised = true;
            StatusDot.Fill              = (SolidColorBrush)FindResource("NeonRed");
            StatusText.Text             = "THREAT DETECTED";
            StatusText.Foreground       = (SolidColorBrush)FindResource("NeonRed");
            StatusBorder.BorderBrush    = (SolidColorBrush)FindResource("NeonRed");
            StatusBorder.Background     = new SolidColorBrush(Color.FromArgb(0x1A, 0xFF, 0x47, 0x57));

            _threatCount++;
            TxtThreatCount.Text = _threatCount.ToString();
            UpdateRiskGauge();
        }

        private void SetSecureStatus()
        {
            _isCompromised = false;
            StatusDot.Fill              = (SolidColorBrush)FindResource("NeonGreen");
            StatusText.Text             = "SYSTEM SECURE";
            StatusText.Foreground       = (SolidColorBrush)FindResource("NeonGreen");
            StatusBorder.BorderBrush    = (SolidColorBrush)FindResource("NeonGreen");
            StatusBorder.Background     = new SolidColorBrush(Color.FromArgb(0x1A, 0x2E, 0xD5, 0x73));
        }

        private void UpdateRiskGauge()
        {
            if (_eventCount == 0) return;

            int riskPercent = Math.Min(100, (int)(_threatCount * 100.0 / _eventCount));

            double circumference = Math.PI * 40.0;
            double dashLen = circumference * riskPercent / 100.0;
            double gapLen = circumference - dashLen;
            RiskGaugeArc.StrokeDashArray = new DoubleCollection { dashLen / 4.0, gapLen / 4.0 + 50 };

            TxtRiskPercent.Text = $"{riskPercent}%";

            if (riskPercent >= 70)
            {
                TxtRiskLabel.Text = "Critical";
                TxtRiskLabel.Foreground = (SolidColorBrush)FindResource("NeonRed");
                RiskGaugeArc.Stroke = (SolidColorBrush)FindResource("NeonRed");
                TxtRiskPercent.Foreground = (SolidColorBrush)FindResource("NeonRed");
            }
            else if (riskPercent >= 40)
            {
                TxtRiskLabel.Text = "Medium";
                TxtRiskLabel.Foreground = (SolidColorBrush)FindResource("NeonAmber");
                RiskGaugeArc.Stroke = (SolidColorBrush)FindResource("NeonAmber");
                TxtRiskPercent.Foreground = (SolidColorBrush)FindResource("NeonAmber");
            }
            else
            {
                TxtRiskLabel.Text = "Low";
                TxtRiskLabel.Foreground = (SolidColorBrush)FindResource("NeonGreen");
                RiskGaugeArc.Stroke = new SolidColorBrush(Color.FromRgb(0xB4, 0x4A, 0xFF));
                TxtRiskPercent.Foreground = new SolidColorBrush(Color.FromRgb(0xB4, 0x4A, 0xFF));
            }
        }

        // ==================================================================
        //  EVENT LOG WATCHER
        // ==================================================================

        private void StartMonitoring()
        {
            try
            {
                var query = new EventLogQuery("Security", PathType.LogName, SECURITY_EVENT_QUERY);
                _eventLogWatcher = new EventLogWatcher(query);
                _eventLogWatcher.EventRecordWritten += OnSecurityEventReceived;
                _eventLogWatcher.Enabled = true;

                AddLogEntry("MONITOR", "EventLogWatcher subscribed to Security:4625 (push model, zero polling).", false);
            }
            catch (EventLogNotFoundException)
            {
                AddLogEntry("ERROR",
                    "Security log not found. Run as Administrator or use 'Simulate Attack' for testing.", false);
            }
            catch (UnauthorizedAccessException)
            {
                AddLogEntry("ERROR",
                    "Access denied to Security log. Run as Administrator or use 'Simulate Attack' for testing.", false);
            }
            catch (Exception ex)
            {
                AddLogEntry("ERROR", $"Failed to start monitoring: {ex.Message}", false);
            }
        }

        private async void OnSecurityEventReceived(object? sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventRecord == null) return;

            try
            {
                string xml = e.EventRecord.ToXml();
                AddLogEntry("EVENT", $"Security Event 4625 captured (Record #{e.EventRecord.RecordId})", false);
                await AnalyzeLogWithAI(xml);
            }
            catch (Exception ex)
            {
                AddLogEntry("ERROR", $"Error processing event: {ex.Message}", false);
            }
        }

        private void StopMonitoring()
        {
            if (_eventLogWatcher != null)
            {
                _eventLogWatcher.Enabled = false;
                _eventLogWatcher.EventRecordWritten -= OnSecurityEventReceived;
                _eventLogWatcher.Dispose();
                _eventLogWatcher = null;
                AddLogEntry("MONITOR", "EventLogWatcher stopped and disposed.", false);
            }
        }

        // ==================================================================
        //  AGENTIC AI ENGINE
        // ==================================================================

        private static readonly string AgentSystemPrompt = """
            You are a Senior SOC Analyst AI agent embedded in an EDR system.
            Your job is to analyze Windows Security Event logs and determine
            if they represent a real threat.

            === AVAILABLE TOOL ===
            Tool name : check_ip
            Description: Checks the reputation of an IP address against a
                         threat intelligence database.  Returns a JSON object
                         with fields: ip, reputation ("malicious" / "clean"),
                         country, and threat_type.

            === INSTRUCTIONS ===
            1. Read the log entry carefully.
            2. If you see an IP address in the log, you MUST call the tool
               by outputting ONLY the following JSON on a single line:
               {"tool": "check_ip", "arg": "THE_IP_ADDRESS"}
            3. Do NOT add any other text when requesting a tool.
            4. If there is no IP address, analyze the log directly and give
               your verdict.

            When giving a final verdict (after receiving tool results or when
            no tool is needed), respond with EXACTLY one of these two lines
            followed by a brief explanation:
               VERDICT: CRITICAL - <explanation>
               VERDICT: SAFE - <explanation>
            """;

        private async Task AnalyzeLogWithAI(string logEntry)
        {
            AddLogEntry("AI-AGENT", "OBSERVE: New log received. Sending to Gemini for analysis...", false);

            string turn1Response = await CallGeminiAsync(AgentSystemPrompt, logEntry);

            if (string.IsNullOrWhiteSpace(turn1Response))
            {
                AddLogEntry("AI-AGENT", "Gemini returned an empty response. Skipping.", false);
                return;
            }

            AddLogEntry("AI-AGENT", $"THINK: Gemini says → {Truncate(turn1Response, 200)}", false);

            var toolCall = ParseToolCall(turn1Response);

            if (toolCall != null)
            {
                AddLogEntry("AI-AGENT",
                    $"ACT: Gemini requested tool '{toolCall.Value.Tool}' with arg '{toolCall.Value.Arg}'", false);

                string? detectedIp = toolCall.Value.Tool == "check_ip" ? toolCall.Value.Arg : null;

                string toolResult = toolCall.Value.Tool switch
                {
                    "check_ip" => CheckIpReputation(toolCall.Value.Arg),
                    _          => JsonSerializer.Serialize(new { error = $"Unknown tool: {toolCall.Value.Tool}" })
                };

                AddLogEntry("AI-AGENT", $"TOOL RESULT: {toolResult}", false);

                int threatIntelScore = 0;
                Task<int>? threatIntelTask = null;
                if (detectedIp != null)
                {
                    threatIntelTask = ThreatIntelService.GetAbuseConfidenceScore(detectedIp);
                }

                string turn2Prompt =
                    $"You previously requested the check_ip tool for the log entry below.\n" +
                    $"Here is the tool result:\n{toolResult}\n\n" +
                    $"Original log entry:\n{Truncate(logEntry, 2000)}\n\n" +
                    $"Now provide your final VERDICT: CRITICAL or SAFE with explanation.";

                string turn2Response = await CallGeminiAsync(AgentSystemPrompt, turn2Prompt);

                if (threatIntelTask != null)
                {
                    threatIntelScore = await threatIntelTask;
                    AddLogEntry("THREAT-INTEL",
                        $"AbuseIPDB Confidence Score for {detectedIp}: {threatIntelScore}/100" +
                        (threatIntelScore >= 76 ? " — HIGH RISK" :
                         threatIntelScore >= 26 ? " — SUSPICIOUS" : " — LOW RISK"), false);
                }

                AddLogEntry("AI-AGENT", $"DECIDE: {Truncate(turn2Response, 300)}", false);

                bool isCritical = turn2Response.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase);
                bool isMaliciousPerThreatIntel = threatIntelScore >= 76;

                AddLogEntry(isCritical ? "CRITICAL" : "SAFE",
                    isCritical
                        ? "Agentic AI has flagged this event as a CRITICAL threat."
                        : "Agentic AI has determined this event is SAFE.",
                    isCritical);

                // Update embedded Network Map
                if (detectedIp != null)
                {
                    await Dispatcher.InvokeAsync(() =>
                    {
                        AddMapNode(detectedIp, isMaliciousPerThreatIntel);
                    });
                }

                if (isCritical && detectedIp != null)
                {
                    _lastDetectedIp = detectedIp;
                    await Dispatcher.InvokeAsync(() =>
                    {
                        TxtLastDetectedIp.Text = $"Flagged: {detectedIp}";
                        BtnBlockIp.IsEnabled = true;
                    });

                    if (_gamifiedModeEnabled)
                    {
                        StartGamificationCountdown(detectedIp, isMaliciousPerThreatIntel);
                    }

                    if (_autoEradicateEnabled)
                    {
                        AddLogEntry("ERADICATE",
                            $"Auto-Eradicate engaged — blocking IP {detectedIp} in Windows Firewall...", false);

                        var result = ResponseEngine.BlockIpInFirewall(detectedIp);

                        AddLogEntry(result.Success ? "ERADICATE" : "ERROR",
                            result.Success
                                ? $"THREAT NEUTRALIZED: IP {detectedIp} blocked. {result.Message}"
                                : $"Firewall block failed: {result.Message}",
                            false);

                        if (result.Success)
                        {
                            _blockedIpCount++;
                            await Dispatcher.InvokeAsync(() =>
                                TxtBlockedCount.Text = _blockedIpCount.ToString());

                            string reportPath = ForensicsReporter.GenerateHtmlReport(
                                detectedIp,
                                "Brute Force (Event 4625)",
                                Truncate(turn2Response, 500),
                                result.Message);

                            string reportFileName = System.IO.Path.GetFileName(reportPath);
                            AddLogEntry("FORENSICS",
                                $"REPORT GENERATED: {reportFileName} → {reportPath}", false);
                        }
                    }
                }
            }
            else
            {
                AddLogEntry("AI-AGENT", $"DECIDE (direct): {Truncate(turn1Response, 300)}", false);

                bool isCritical = turn1Response.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase);
                AddLogEntry(isCritical ? "CRITICAL" : "SAFE",
                    isCritical
                        ? "Agentic AI has flagged this event as a CRITICAL threat."
                        : "Agentic AI has determined this event is SAFE.",
                    isCritical);
            }
        }

        // ==================================================================
        //  GEMINI API CALLER
        // ==================================================================

        private async Task<string> CallGeminiAsync(string systemPrompt, string userMessage)
        {
            string url = $"{GEMINI_ENDPOINT}:generateContent?key={API_KEY}";

            var requestBody = new
            {
                system_instruction = new
                {
                    parts = new[] { new { text = systemPrompt } }
                },
                contents = new[]
                {
                    new
                    {
                        role = "user",
                        parts = new[] { new { text = userMessage } }
                    }
                },
                generationConfig = new
                {
                    temperature = 0.2,
                    maxOutputTokens = 1024
                }
            };

            string json = JsonSerializer.Serialize(requestBody);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");

            try
            {
                HttpResponseMessage response = await _httpClient.PostAsync(url, content);

                if (!response.IsSuccessStatusCode)
                {
                    string errorBody = await response.Content.ReadAsStringAsync();
                    AddLogEntry("API-ERROR", $"Gemini returned {response.StatusCode}: {Truncate(errorBody, 200)}", false);
                    return string.Empty;
                }

                string responseJson = await response.Content.ReadAsStringAsync();
                return ExtractGeminiText(responseJson);
            }
            catch (TaskCanceledException)
            {
                AddLogEntry("API-ERROR", "Gemini request timed out.", false);
                return string.Empty;
            }
            catch (HttpRequestException ex)
            {
                AddLogEntry("API-ERROR", $"Network error calling Gemini: {ex.Message}", false);
                return string.Empty;
            }
        }

        private static string ExtractGeminiText(string responseJson)
        {
            try
            {
                using var doc = JsonDocument.Parse(responseJson);
                return doc.RootElement
                    .GetProperty("candidates")[0]
                    .GetProperty("content")
                    .GetProperty("parts")[0]
                    .GetProperty("text")
                    .GetString() ?? string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }

        // ==================================================================
        //  TOOL CALL PARSER
        // ==================================================================

        private static (string Tool, string Arg)? ParseToolCall(string aiResponse)
        {
            var match = Regex.Match(
                aiResponse,
                @"\{\s*""tool""\s*:\s*""(?<tool>[^""]+)""\s*,\s*""arg""\s*:\s*""(?<arg>[^""]+)""\s*\}",
                RegexOptions.IgnoreCase);

            if (match.Success)
            {
                return (match.Groups["tool"].Value, match.Groups["arg"].Value);
            }

            match = Regex.Match(
                aiResponse,
                @"\{\s*""arg""\s*:\s*""(?<arg>[^""]+)""\s*,\s*""tool""\s*:\s*""(?<tool>[^""]+)""\s*\}",
                RegexOptions.IgnoreCase);

            return match.Success ? (match.Groups["tool"].Value, match.Groups["arg"].Value) : null;
        }

        // ==================================================================
        //  MOCK TOOL: IP REPUTATION CHECK
        // ==================================================================

        private static string CheckIpReputation(string ip)
        {
            if (ip.StartsWith("192.168.") || ip.StartsWith("10.") ||
                ip.StartsWith("172.16.") || ip.StartsWith("172.17.") ||
                ip.StartsWith("172.18.") || ip.StartsWith("172.19.") ||
                ip.StartsWith("172.2") || ip.StartsWith("172.30.") ||
                ip.StartsWith("172.31.") || ip == "127.0.0.1")
            {
                return JsonSerializer.Serialize(new
                {
                    ip,
                    reputation = "clean",
                    country = "INTERNAL",
                    threat_type = "none",
                    confidence = 100,
                    last_seen = "N/A",
                    note = "RFC-1918 private address — internal network traffic"
                });
            }

            var threatIntelDb = new Dictionary<string, object>
            {
                ["203.0.113.50"] = new
                {
                    ip = "203.0.113.50",
                    reputation = "malicious",
                    country = "CN",
                    threat_type = "brute_force_ssh",
                    confidence = 92,
                    last_seen = "2026-02-12"
                },
                ["198.51.100.23"] = new
                {
                    ip = "198.51.100.23",
                    reputation = "malicious",
                    country = "RU",
                    threat_type = "credential_stuffing",
                    confidence = 88,
                    last_seen = "2026-02-11"
                },
                ["45.155.205.99"] = new
                {
                    ip = "45.155.205.99",
                    reputation = "malicious",
                    country = "KP",
                    threat_type = "apt_c2_beacon",
                    confidence = 95,
                    last_seen = "2026-02-13"
                },
                ["185.220.101.34"] = new
                {
                    ip = "185.220.101.34",
                    reputation = "malicious",
                    country = "RU",
                    threat_type = "tor_exit_relay",
                    confidence = 90,
                    last_seen = "2026-02-14"
                },
                ["91.240.118.172"] = new
                {
                    ip = "91.240.118.172",
                    reputation = "malicious",
                    country = "IR",
                    threat_type = "scanning_recon",
                    confidence = 85,
                    last_seen = "2026-02-10"
                },
                ["23.129.64.210"] = new
                {
                    ip = "23.129.64.210",
                    reputation = "malicious",
                    country = "US",
                    threat_type = "tor_exit_node",
                    confidence = 82,
                    last_seen = "2026-02-13"
                }
            };

            if (threatIntelDb.TryGetValue(ip, out var entry))
            {
                return JsonSerializer.Serialize(entry);
            }

            return JsonSerializer.Serialize(new
            {
                ip,
                reputation = "suspicious",
                country = "UNKNOWN",
                threat_type = "not_in_database",
                confidence = 50,
                last_seen = "N/A"
            });
        }

        // ==================================================================
        //  ATTACK SIMULATOR
        // ==================================================================

        private async Task SimulateAttackAsync()
        {
            AddLogEntry("SIMULATE", "Red Team Engine spinning up — selecting random scenario...", false);

            var scenario = RedTeamSimulator.GenerateAttackScenario();

            AddLogEntry("SIMULATE", $"Scenario selected: [{scenario.Name}]", false);
            AddLogEntry("SIMULATE", scenario.Description, false);

            await AnalyzeLogWithAI(scenario.LogPayload);
        }

        // ==================================================================
        //  BUTTON CLICK HANDLERS
        // ==================================================================

        private void BtnStartMonitoring_Click(object sender, RoutedEventArgs e)
        {
            StartMonitoring();
            BtnStartMonitoring.IsEnabled = false;
            BtnStopMonitoring.IsEnabled  = true;
        }

        private void BtnStopMonitoring_Click(object sender, RoutedEventArgs e)
        {
            StopMonitoring();
            BtnStartMonitoring.IsEnabled = true;
            BtnStopMonitoring.IsEnabled  = false;
        }

        private async void BtnSimulateAttack_Click(object sender, RoutedEventArgs e)
        {
            BtnSimulateAttack.IsEnabled = false;
            await SimulateAttackAsync();
            BtnSimulateAttack.IsEnabled = true;
        }

        private void BtnClearFeed_Click(object sender, RoutedEventArgs e)
        {
            EventFeedList.Items.Clear();
            _eventCount = 0;
            _threatCount = 0;
            EventCountText.Text = "0";
            TxtThreatCount.Text = "0";
            TxtRiskPercent.Text = "0%";
            TxtRiskLabel.Text = "Low";
            TxtRiskLabel.Foreground = (SolidColorBrush)FindResource("NeonGreen");
            RiskGaugeArc.StrokeDashArray = new DoubleCollection { 0, 100 };
            RiskGaugeArc.Stroke = new SolidColorBrush(Color.FromRgb(0xB4, 0x4A, 0xFF));
            TxtRiskPercent.Foreground = new SolidColorBrush(Color.FromRgb(0xB4, 0x4A, 0xFF));
            SetSecureStatus();
            ClearMap();
        }

        // ==================================================================
        //  COUNTERMEASURE HANDLERS
        // ==================================================================

        private void ChkAutoEradicate_Changed(object sender, RoutedEventArgs e)
        {
            _autoEradicateEnabled = ChkAutoEradicate.IsChecked == true;
            AddLogEntry("CONFIG",
                _autoEradicateEnabled
                    ? "Active Defense: Auto-Eradicate mode ENABLED. CRITICAL threats will be blocked automatically."
                    : "Active Defense: Auto-Eradicate mode DISABLED.",
                false);
        }

        private void BtnBlockIp_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_lastDetectedIp))
            {
                AddLogEntry("WARN", "No IP address available to block.", false);
                return;
            }

            if (_gamifiedModeEnabled)
            {
                ScoreBlockAction(_lastDetectedIp);
            }

            AddLogEntry("ERADICATE",
                $"Manual block initiated for IP {_lastDetectedIp}...", false);

            var result = ResponseEngine.BlockIpInFirewall(_lastDetectedIp);

            AddLogEntry(result.Success ? "ERADICATE" : "ERROR",
                result.Success
                    ? $"THREAT NEUTRALIZED: IP {_lastDetectedIp} blocked. {result.Message}"
                    : $"Firewall block failed: {result.Message}",
                false);

            if (result.Success)
            {
                _blockedIpCount++;
                TxtBlockedCount.Text = _blockedIpCount.ToString();
                BtnBlockIp.IsEnabled = false;
            }
        }

        // ==================================================================
        //  MODULE 2 — EMBEDDED NETWORK MAP
        // ==================================================================

        /// <summary>Toggle the network map panel visibility.</summary>
        private void BtnNetworkMap_Click(object sender, RoutedEventArgs e)
        {
            if (NetworkMapPanel.Visibility == Visibility.Visible)
            {
                NetworkMapPanel.Visibility = Visibility.Collapsed;
                AddLogEntry("MAP", "Network Map panel hidden.", false);
            }
            else
            {
                NetworkMapPanel.Visibility = Visibility.Visible;
                AddLogEntry("MAP", "Network Map panel shown.", false);
            }
        }

        /// <summary>Fired when the embedded map canvas gets its size.</summary>
        private void MapCanvas_SizeChanged(object sender, SizeChangedEventArgs e)
        {
            _mapCenterX = MapCanvas.ActualWidth / 2;
            _mapCenterY = MapCanvas.ActualHeight / 2;

            if (_mapCenterNode == null)
            {
                DrawMapCenterNode();
            }
            else
            {
                Canvas.SetLeft(_mapCenterNode, _mapCenterX - CENTER_NODE_SIZE / 2);
                Canvas.SetTop(_mapCenterNode, _mapCenterY - CENTER_NODE_SIZE / 2);
            }
        }

        /// <summary>Draw the localhost centre node on the embedded map.</summary>
        private void DrawMapCenterNode()
        {
            var glow = new Ellipse
            {
                Width  = CENTER_NODE_SIZE + 14,
                Height = CENTER_NODE_SIZE + 14,
                Fill   = MapBrushBlueGlow
            };
            Canvas.SetLeft(glow, _mapCenterX - (CENTER_NODE_SIZE + 14) / 2);
            Canvas.SetTop(glow, _mapCenterY - (CENTER_NODE_SIZE + 14) / 2);
            MapCanvas.Children.Add(glow);

            _mapCenterNode = new Ellipse
            {
                Width           = CENTER_NODE_SIZE,
                Height          = CENTER_NODE_SIZE,
                Fill            = MapBrushBlue,
                StrokeThickness = 2,
                Stroke          = new SolidColorBrush(Color.FromRgb(0x66, 0xAA, 0xFF))
            };
            Canvas.SetLeft(_mapCenterNode, _mapCenterX - CENTER_NODE_SIZE / 2);
            Canvas.SetTop(_mapCenterNode, _mapCenterY - CENTER_NODE_SIZE / 2);
            MapCanvas.Children.Add(_mapCenterNode);

            var label = new TextBlock
            {
                Text       = "LOCALHOST",
                Foreground = MapBrushBlue,
                FontSize   = 8,
                FontWeight = FontWeights.Bold,
                FontFamily = new FontFamily("Cascadia Code, Consolas, Courier New")
            };
            label.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Canvas.SetLeft(label, _mapCenterX - label.DesiredSize.Width / 2);
            Canvas.SetTop(label, _mapCenterY + CENTER_NODE_SIZE / 2 + 3);
            MapCanvas.Children.Add(label);
        }

        /// <summary>Add an IP node to the embedded network map.</summary>
        private void AddMapNode(string ip, bool isMalicious)
        {
            if (_mapNodes.ContainsKey(ip)) return;

            _mapNodeCount++;
            TxtNodeCount.Text = $"{_mapNodeCount} node{(_mapNodeCount == 1 ? "" : "s")}";

            double goldenAngle = Math.PI * (3.0 - Math.Sqrt(5.0));
            double angle = _mapNodeCount * goldenAngle;

            double radiusJitter = ORBIT_RADIUS + Random.Shared.Next(-20, 20);
            double nodeX = _mapCenterX + Math.Cos(angle) * radiusJitter;
            double nodeY = _mapCenterY + Math.Sin(angle) * radiusJitter;

            nodeX = Math.Clamp(nodeX, SATELLITE_NODE_SIZE, MapCanvas.ActualWidth - SATELLITE_NODE_SIZE);
            nodeY = Math.Clamp(nodeY, SATELLITE_NODE_SIZE, MapCanvas.ActualHeight - SATELLITE_NODE_SIZE);

            var edge = new Line
            {
                X1              = _mapCenterX,
                Y1              = _mapCenterY,
                X2              = nodeX,
                Y2              = nodeY,
                Stroke          = isMalicious ? MapBrushEdgeBad : MapBrushEdgeSafe,
                StrokeThickness = 1.2,
                StrokeDashArray = isMalicious ? new DoubleCollection { 4, 2 } : null
            };
            MapCanvas.Children.Add(edge);

            SolidColorBrush nodeFill = isMalicious ? MapBrushRed : MapBrushGreen;

            var node = new Ellipse
            {
                Width           = SATELLITE_NODE_SIZE,
                Height          = SATELLITE_NODE_SIZE,
                Fill            = nodeFill,
                StrokeThickness = 1.2,
                Stroke          = nodeFill,
                Opacity         = 0.9
            };
            Canvas.SetLeft(node, nodeX - SATELLITE_NODE_SIZE / 2);
            Canvas.SetTop(node, nodeY - SATELLITE_NODE_SIZE / 2);
            MapCanvas.Children.Add(node);

            _mapNodes[ip] = node;

            var ipLabel = new TextBlock
            {
                Text       = ip,
                Foreground = MapBrushLabel,
                FontSize   = 8,
                FontFamily = new FontFamily("Cascadia Code, Consolas, Courier New")
            };

            double labelX = nodeX + SATELLITE_NODE_SIZE / 2 + 4;
            if (labelX + 90 > MapCanvas.ActualWidth)
            {
                ipLabel.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                labelX = nodeX - SATELLITE_NODE_SIZE / 2 - ipLabel.DesiredSize.Width - 4;
            }

            Canvas.SetLeft(ipLabel, labelX);
            Canvas.SetTop(ipLabel, nodeY - 5);
            MapCanvas.Children.Add(ipLabel);
        }

        /// <summary>Clear the embedded map and redraw centre node.</summary>
        private void ClearMap()
        {
            MapCanvas.Children.Clear();
            _mapNodes.Clear();
            _mapNodeCount = 0;
            _mapCenterNode = null;
            TxtNodeCount.Text = "0 nodes";
            DrawMapCenterNode();
        }

        // ==================================================================
        //  MODULE 3 — WAR ROOM (Gamification Engine)
        // ==================================================================
        //
        //  SCORING RULES
        //  ─────────────
        //  +1000 points : User manually blocks a MALICIOUS IP within 10s
        //  -500  points : User blocks a SAFE IP (false positive penalty)
        //  -200  points : 10-second countdown expires without user action
        //

        private void ChkGamifiedMode_Changed(object sender, RoutedEventArgs e)
        {
            _gamifiedModeEnabled = ChkGamifiedMode.IsChecked == true;

            if (_gamifiedModeEnabled)
            {
                _score = 0;
                TxtCountdown.Text = "--";
                AddLogEntry("WAR-ROOM",
                    "Gamified Mode ENABLED. Score reset to 0. Block threats fast for points!", false);
            }
            else
            {
                StopGamificationCountdown();
                AddLogEntry("WAR-ROOM",
                    $"Gamified Mode DISABLED. Final score: {_score}.", false);
            }
        }

        private void StartGamificationCountdown(string ip, bool isMalicious)
        {
            Dispatcher.InvokeAsync(() =>
            {
                if (_pendingThreatIp != null) return;

                _pendingThreatIp = ip;
                _pendingThreatIsMalicious = isMalicious;
                _threatDetectedAt = DateTime.UtcNow;
                _countdownSeconds = 10;

                TxtCountdown.Text = "10s";
                TxtCountdown.Foreground = (SolidColorBrush)FindResource("NeonGreen");

                AddLogEntry("WAR-ROOM",
                    $"THREAT DETECTED: {ip} — You have 10 seconds to respond! Block or ignore.", false);

                _gamificationTimer?.Start();
            });
        }

        private void GamificationTimer_Tick(object? sender, EventArgs e)
        {
            _countdownSeconds--;

            if (_countdownSeconds <= 0)
            {
                _score -= 200;
                TxtCountdown.Text = "EXPIRED";
                TxtCountdown.Foreground = (SolidColorBrush)FindResource("NeonRed");

                AddLogEntry("WAR-ROOM",
                    $"-200 POINTS: Timer expired for {_pendingThreatIp}. Total score: {_score}", false);

                StopGamificationCountdown();
            }
            else
            {
                TxtCountdown.Text = $"{_countdownSeconds}s";

                if (_countdownSeconds <= 3)
                    TxtCountdown.Foreground = (SolidColorBrush)FindResource("NeonRed");
                else if (_countdownSeconds <= 6)
                    TxtCountdown.Foreground = (SolidColorBrush)FindResource("NeonAmber");
            }
        }

        private void StopGamificationCountdown()
        {
            _gamificationTimer?.Stop();
            _pendingThreatIp = null;
            _threatDetectedAt = null;
            _pendingThreatIsMalicious = false;

            Dispatcher.InvokeAsync(() => TxtCountdown.Text = "--");
        }

        private void ScoreBlockAction(string blockedIp)
        {
            bool respondedToActiveThreat = _pendingThreatIp == blockedIp
                                           && _threatDetectedAt != null
                                           && (DateTime.UtcNow - _threatDetectedAt.Value).TotalSeconds <= 10;

            if (_pendingThreatIsMalicious && respondedToActiveThreat)
            {
                _score += 1000;
                AddLogEntry("WAR-ROOM",
                    $"+1000 POINTS: Malicious IP {blockedIp} blocked in time! Total score: {_score}", false);
            }
            else if (!_pendingThreatIsMalicious || !respondedToActiveThreat)
            {
                bool isTrulyMalicious = _pendingThreatIp == blockedIp && _pendingThreatIsMalicious;

                if (!isTrulyMalicious)
                {
                    _score -= 500;
                    AddLogEntry("WAR-ROOM",
                        $"-500 POINTS: Blocked a safe IP ({blockedIp})! False positive penalty. Total score: {_score}", false);
                }
                else
                {
                    AddLogEntry("WAR-ROOM",
                        $"0 POINTS: Correct block but too slow. No bonus. Total score: {_score}", false);
                }
            }

            StopGamificationCountdown();
        }

        // ==================================================================
        //  FORENSICS
        // ==================================================================

        private void OpenReportsFolder_Click(object sender, RoutedEventArgs e)
        {
            string reportsPath = System.IO.Path.GetFullPath("IncidentReports");

            if (!Directory.Exists(reportsPath))
            {
                Directory.CreateDirectory(reportsPath);
                AddLogEntry("FORENSICS", "Reports folder created (no reports yet).", false);
            }

            Process.Start("explorer.exe", reportsPath);
        }

        // ==================================================================
        //  CLEANUP
        // ==================================================================

        private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            StopMonitoring();
            _gamificationTimer?.Stop();
            _httpClient.Dispose();
        }

        // ==================================================================
        //  UTILITY
        // ==================================================================

        private static string Truncate(string value, int maxLength)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;
            value = value.ReplaceLineEndings(" ");
            return value.Length <= maxLength ? value : string.Concat(value.AsSpan(0, maxLength), "...");
        }
    }
}
