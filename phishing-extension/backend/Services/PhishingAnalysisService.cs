// =============================================
// PhishGuard Pro - Core Analysis Service
// =============================================

using PhishGuard.Api.Models;
using System.Text.RegularExpressions;

namespace PhishGuard.Api.Services;

public interface IPhishingAnalysisService
{
    Task<EmailAnalysisResult> AnalyzeEmailAsync(EmailAnalysisRequest request);
    Task<BatchAnalysisResult> AnalyzeBatchAsync(List<EmailAnalysisRequest> emails);
}

public class PhishingAnalysisService : IPhishingAnalysisService
{
    private readonly ILogger<PhishingAnalysisService> _logger;

    // ---- Từ khóa tiếng Việt & Tiếng Anh ----
    private static readonly string[] PhishingKeywordsVietnamese =
    [
        "xác minh tài khoản", "tài khoản bị khóa", "cập nhật thông tin",
        "mật khẩu hết hạn", "trúng thưởng", "ngân hàng yêu cầu",
        "xác nhận danh tính", "hệ thống phát hiện", "bảo mật vi phạm",
        "đăng nhập ngay", "click ngay", "hành động khẩn cấp",
        "tài khoản sẽ bị đình chỉ", "thông tin cá nhân", "số thẻ ngân hàng",
        "mã otp", "chuyển tiền ngay"
    ];

    private static readonly string[] PhishingKeywordsEnglish =
    [
        "verify your account", "account will be suspended", "click here immediately",
        "urgent action required", "password expired", "confirm your identity",
        "update payment information", "your account has been compromised",
        "immediate action required", "security alert", "bank account details",
        "social security number", "credit card information", "login credentials",
        "we detected suspicious activity", "your account will be closed",
        "verify now", "confirm now", "limited time offer", "winner notification",
        "claim your prize", "you have been selected"
    ];

    private static readonly string[] SuspiciousKeywords =
    [
        "free", "discount", "offer expires", "act now", "special offer",
        "you won", "congratulations", "miễn phí", "khuyến mãi", "ưu đãi",
        "deal", "promotion", "earn money", "work from home",
        "click below", "click the link", "follow the link"
    ];

    private static readonly string[] ThreatKeywords =
    [
        "legal action", "lawsuit", "arrest", "fine", "penalty",
        "debt collection", "irs notice", "tax refund", "phạt tiền",
        "kiện tụng", "bắt giữ", "nợ cũ", "hoàn thuế"
    ];

    private static readonly string[] FreeEmailProviders =
    [
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
        "aol.com", "icloud.com", "mail.com", "protonmail.com"
    ];

    // Tổ chức hay bị giả mạo
    private static readonly Dictionary<string, string[]> ImitatedOrganizations = new(StringComparer.OrdinalIgnoreCase)
    {
        ["bank"] = ["bankofamerica", "chase", "wellsfargo", "citibank", "hsbc", "vietcombank", "techcombank", "bidv", "agribank", "mbbank"],
        ["tech"] = ["paypal", "google", "facebook", "apple", "microsoft", "amazon", "netflix"],
        ["government"] = ["irs", "gov", "mof", "police", "conganan", "thuevietnam"]
    };

    // Domain nguy hiểm
    private static readonly string[] SuspiciousTLDs = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".download"];

    private static readonly Regex IpAddressRegex = new(@"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", RegexOptions.Compiled);
    private static readonly Regex UrlRegex = new(@"https?://[^\s""'<>]+", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex EmailRegex = new(@"[\w\.-]+@[\w\.-]+\.\w+", RegexOptions.Compiled);

    public PhishingAnalysisService(ILogger<PhishingAnalysisService> logger)
    {
        _logger = logger;
    }

    public async Task<EmailAnalysisResult> AnalyzeEmailAsync(EmailAnalysisRequest request)
    {
        _logger.LogInformation("Analyzing email: {Subject} from {Sender}", request.Subject, request.Sender);

        var result = new EmailAnalysisResult { EmailId = request.Id };
        int totalScore = 0;

        // 1. Phân tích người gửi
        var senderAnalysis = AnalyzeSender(request.Sender ?? "");
        result.Sender = senderAnalysis;
        if (senderAnalysis.IsSpoofingOrganization) totalScore += 35;
        if (senderAnalysis.IsSuspiciousDomain) totalScore += 20;
        if (senderAnalysis.IsFreeEmailProvider && senderAnalysis.IsSpoofingOrganization) totalScore += 15;

        // 2. Phân tích nội dung
        var fullText = $"{request.Subject} {request.Body}".ToLowerInvariant();
        var contentAnalysis = AnalyzeContent(fullText);
        result.Content = contentAnalysis;

        // Từ khóa phishing
        foreach (var kw in PhishingKeywordsVietnamese.Concat(PhishingKeywordsEnglish))
        {
            if (fullText.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                totalScore += 18;
                result.Threats.Add(new ThreatDetail
                {
                    Type = "keyword",
                    Text = kw,
                    Severity = "high",
                    Score = 18,
                    Description = "Từ khóa phishing điển hình"
                });
            }
        }

        // Từ khóa đáng ngờ
        foreach (var kw in SuspiciousKeywords)
        {
            if (fullText.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                totalScore += 8;
                result.Threats.Add(new ThreatDetail
                {
                    Type = "keyword",
                    Text = kw,
                    Severity = "medium",
                    Score = 8,
                    Description = "Từ khóa marketing thao túng"
                });
            }
        }

        // Ngôn ngữ đe dọa
        foreach (var kw in ThreatKeywords)
        {
            if (fullText.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                totalScore += 25;
                result.Threats.Add(new ThreatDetail
                {
                    Type = "urgency",
                    Text = kw,
                    Severity = "high",
                    Score = 25,
                    Description = "Ngôn ngữ đe dọa/áp lực"
                });
            }
        }

        // 3. Phân tích liên kết
        var allLinks = (request.Links ?? new List<string>());
        if (string.IsNullOrEmpty(request.Links?.FirstOrDefault()))
        {
            // Extract links from body
            var bodyLinks = UrlRegex.Matches(request.Body ?? "").Select(m => m.Value).ToList();
            allLinks = bodyLinks;
        }

        foreach (var link in allLinks.Take(20))
        {
            var linkAnalysis = AnalyzeLink(link);
            result.Links.Add(linkAnalysis);

            if (linkAnalysis.Status == "malicious")
            {
                totalScore += 30;
                result.Threats.Add(new ThreatDetail
                {
                    Type = "link",
                    Text = link.Length > 60 ? link[..60] + "..." : link,
                    Severity = "high",
                    Score = 30,
                    Description = linkAnalysis.Reason
                });
            }
            else if (linkAnalysis.Status == "suspicious")
            {
                totalScore += 15;
                result.Threats.Add(new ThreatDetail
                {
                    Type = "link",
                    Text = link.Length > 60 ? link[..60] + "..." : link,
                    Severity = "medium",
                    Score = 15,
                    Description = linkAnalysis.Reason
                });
            }
        }

        // 4. Kiểm tra giả mạo tổ chức từ người gửi
        if (senderAnalysis.IsSpoofingOrganization)
        {
            result.Threats.Add(new ThreatDetail
            {
                Type = "spoofing",
                Text = senderAnalysis.SpoofedOrganization ?? "Tổ chức không xác định",
                Severity = "high",
                Score = 35,
                Description = $"Giả mạo {senderAnalysis.SpoofedOrganization}"
            });
        }

        // 5. Suspicious sender domain
        if (senderAnalysis.IsSuspiciousDomain)
        {
            result.Threats.Add(new ThreatDetail
            {
                Type = "domain",
                Text = senderAnalysis.Domain,
                Severity = "high",
                Score = 20,
                Description = "Domain người gửi đáng ngờ"
            });
        }

        // 6. Content analysis thêm
        if (contentAnalysis.HasUrgencyKeywords) totalScore += 10;
        if (contentAnalysis.HasCredentialRequests) totalScore += 25;
        if (contentAnalysis.HasMoneyRelated) totalScore += 15;
        if (contentAnalysis.HasExcessivePunctuation) totalScore += 5;

        // 7. Tính toán mức rủi ro
        totalScore = Math.Min(totalScore, 100);
        result.RiskPercent = totalScore;

        if (totalScore >= 50)
            result.RiskLevel = RiskLevel.PHISHING;
        else if (totalScore >= 25)
            result.RiskLevel = RiskLevel.SUSPICIOUS;
        else
            result.RiskLevel = RiskLevel.SAFE;

        // 8. Summary
        result.Summary = GenerateSummary(result);

        // Limit threats to top 10
        result.Threats = result.Threats
            .OrderByDescending(t => t.Score)
            .Take(10)
            .ToList();

        await Task.CompletedTask; // Placeholder cho async operations
        return result;
    }

    public async Task<BatchAnalysisResult> AnalyzeBatchAsync(List<EmailAnalysisRequest> emails)
    {
        var tasks = emails.Select(async email =>
        {
            var result = await AnalyzeEmailAsync(email);
            return new EmailBatchItem { EmailId = email.Id, Result = result };
        });

        var results = await Task.WhenAll(tasks);

        return new BatchAnalysisResult
        {
            Results = results.ToList(),
            TotalScanned = results.Length,
            ThreatCount = results.Count(r => r.Result.RiskLevel != RiskLevel.SAFE)
        };
    }

    private SenderAnalysis AnalyzeSender(string senderEmail)
    {
        var analysis = new SenderAnalysis { Email = senderEmail };
        
        if (string.IsNullOrWhiteSpace(senderEmail)) return analysis;

        var match = EmailRegex.Match(senderEmail);
        if (!match.Success) return analysis;

        var email = match.Value.ToLowerInvariant();
        var domain = email.Contains('@') ? email.Split('@')[1] : "";
        analysis.Domain = domain;

        // Free email provider
        analysis.IsFreeEmailProvider = FreeEmailProviders.Any(p => domain.EndsWith(p, StringComparison.OrdinalIgnoreCase));

        // Suspicious domain
        analysis.IsSuspiciousDomain = SuspiciousTLDs.Any(tld => domain.EndsWith(tld)) ||
                                       IpAddressRegex.IsMatch(domain);

        // Organization spoofing
        foreach (var (category, keywords) in ImitatedOrganizations)
        {
            foreach (var kw in keywords)
            {
                if (senderEmail.Contains(kw, StringComparison.OrdinalIgnoreCase) && analysis.IsFreeEmailProvider)
                {
                    analysis.IsSpoofingOrganization = true;
                    analysis.SpoofedOrganization = char.ToUpper(kw[0]) + kw[1..];
                    break;
                }
            }
        }

        // Trust score
        analysis.TrustScore = 100;
        if (analysis.IsFreeEmailProvider) analysis.TrustScore -= 20;
        if (analysis.IsSuspiciousDomain) analysis.TrustScore -= 40;
        if (analysis.IsSpoofingOrganization) analysis.TrustScore -= 50;
        analysis.TrustScore = Math.Max(0, analysis.TrustScore);

        return analysis;
    }

    private ContentAnalysis AnalyzeContent(string text)
    {
        var analysis = new ContentAnalysis();

        analysis.HasUrgencyKeywords = ContainsAny(text, ["urgent", "immediately", "now", "today only", "expires", "khẩn cấp", "ngay lập tức"]);
        analysis.HasCredentialRequests = ContainsAny(text, ["password", "username", "login", "credential", "mật khẩu", "đăng nhập", "tài khoản"]);
        analysis.HasMoneyRelated = ContainsAny(text, ["money", "payment", "bank", "transfer", "tiền", "thanh toán", "chuyển khoản", "ngân hàng"]);
        analysis.HasThreatLanguage = ContainsAny(text, ["suspend", "terminate", "close", "ban", "đình chỉ", "chấm dứt", "khóa"]);
        analysis.HasExcessivePunctuation = CountOccurrences(text, "!") > 3 || CountOccurrences(text, "?!") > 1;

        // Count links
        var links = UrlRegex.Matches(text);
        analysis.LinkCount = links.Count;

        return analysis;
    }

    private LinkAnalysis AnalyzeLink(string url)
    {
        var analysis = new LinkAnalysis { Url = url };

        try
        {
            var uri = new Uri(url);
            var host = uri.Host.ToLowerInvariant();
            var path = uri.PathAndQuery.ToLowerInvariant();

            // IP address URL
            if (IpAddressRegex.IsMatch(host))
            {
                analysis.IsIpAddress = true;
                analysis.Status = "malicious";
                analysis.Reason = "URL dùng địa chỉ IP thay vì tên miền";
                return analysis;
            }

            // Suspicious TLD
            if (SuspiciousTLDs.Any(tld => host.EndsWith(tld)))
            {
                analysis.IsSuspiciousDomain = true;
                analysis.Status = "suspicious";
                analysis.Reason = "Tên miền cấp cao đáng ngờ";
            }

            // Suspicious path patterns
            if (ContainsAny(path, ["/login", "/signin", "/verify", "/account", "/secure", "/update", "/confirm"]))
            {
                analysis.HasSuspiciousPath = true;
                if (analysis.Status != "malicious") analysis.Status = "suspicious";
                analysis.Reason ??= "Đường dẫn yêu cầu thông tin đăng nhập";
            }

            // Known malicious patterns
            if (ContainsAny(host, ["bit.ly", "tinyurl", "goo.gl", "t.co"]) &&
                ContainsAny(path, ["/login", "/account", "/bank", "/secure"]))
            {
                analysis.Status = "suspicious";
                analysis.Reason = "URL rút gọn dẫn đến trang đăng nhập";
            }

            analysis.Status ??= "safe";
        }
        catch
        {
            analysis.Status = "suspicious";
            analysis.Reason = "URL không hợp lệ";
        }

        return analysis;
    }

    private string GenerateSummary(EmailAnalysisResult result)
    {
        return result.RiskLevel switch
        {
            RiskLevel.PHISHING => $"Email này có nguy cơ phishing CAO ({result.RiskPercent}%). " +
                $"Phát hiện {result.Threats.Count} mối đe dọa. KHÔNG nhấp vào liên kết hoặc cung cấp thông tin cá nhân.",
            RiskLevel.SUSPICIOUS => $"Email này có một số dấu hiệu đáng ngờ ({result.RiskPercent}%). " +
                $"Hãy cẩn thận và xác minh danh tính người gửi trước khi thực hiện bất kỳ hành động nào.",
            _ => $"Email này có vẻ an toàn (Rủi ro: {result.RiskPercent}%). Không phát hiện mối đe dọa đáng kể."
        };
    }

    private static bool ContainsAny(string text, string[] keywords) =>
        keywords.Any(kw => text.Contains(kw, StringComparison.OrdinalIgnoreCase));

    private static int CountOccurrences(string text, string search) =>
        (text.Length - text.Replace(search, "").Length) / search.Length;
}
