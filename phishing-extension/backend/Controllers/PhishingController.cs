// =============================================
// PhishGuard Pro - Phishing Analysis Controller
// =============================================

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;
using PhishGuard.Api.Models;
using PhishGuard.Api.Services;

namespace PhishGuard.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public class PhishingController : ControllerBase
{
    private readonly IPhishingAnalysisService _analysisService;
    private readonly IMemoryCache _cache;
    private readonly ILogger<PhishingController> _logger;
    private static SystemStats _systemStats = new();

    public PhishingController(
        IPhishingAnalysisService analysisService,
        IMemoryCache cache,
        ILogger<PhishingController> logger)
    {
        _analysisService = analysisService;
        _cache = cache;
        _logger = logger;
    }

    /// <summary>Phân tích một email</summary>
    [HttpPost("analyze")]
    [ProducesResponseType(typeof(EmailAnalysisResult), 200)]
    [ProducesResponseType(400)]
    public async Task<IActionResult> AnalyzeEmail([FromBody] EmailAnalysisRequest request)
    {
        if (request == null)
            return BadRequest(new { error = "Dữ liệu email không hợp lệ" });

        if (string.IsNullOrWhiteSpace(request.Subject) && string.IsNullOrWhiteSpace(request.Body))
            return BadRequest(new { error = "Email phải có tiêu đề hoặc nội dung" });

        // Cache key dựa trên subject + sender
        var cacheKey = $"email_{HashEmail(request.Subject, request.Sender)}";

        if (_cache.TryGetValue(cacheKey, out EmailAnalysisResult? cachedResult))
        {
            _logger.LogDebug("Cache hit for email: {Subject}", request.Subject);
            return Ok(cachedResult);
        }

        try
        {
            var result = await _analysisService.AnalyzeEmailAsync(request);

            // Update stats
            Interlocked.Increment(ref _systemStats._totalAnalyzed);
            if (result.RiskLevel == RiskLevel.PHISHING)
                Interlocked.Increment(ref _systemStats._phishingDetected);
            else if (result.RiskLevel == RiskLevel.SUSPICIOUS)
                Interlocked.Increment(ref _systemStats._suspiciousDetected);
            else
                Interlocked.Increment(ref _systemStats._safeDetected);

            // Cache for 5 minutes
            _cache.Set(cacheKey, result, TimeSpan.FromMinutes(5));

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error analyzing email: {Subject}", request.Subject);
            return StatusCode(500, new { error = "Lỗi khi phân tích email" });
        }
    }

    /// <summary>Phân tích hàng loạt email (dành cho inbox view)</summary>
    [HttpPost("analyze-batch")]
    [ProducesResponseType(typeof(BatchAnalysisResult), 200)]
    [ProducesResponseType(400)]
    public async Task<IActionResult> AnalyzeBatch([FromBody] BatchAnalysisRequest request)
    {
        if (request?.Emails == null || !request.Emails.Any())
            return BadRequest(new { error = "Danh sách email trống" });

        if (request.Emails.Count > 50)
            return BadRequest(new { error = "Tối đa 50 email mỗi batch" });

        try
        {
            var result = await _analysisService.AnalyzeBatchAsync(request.Emails);
            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in batch analysis");
            return StatusCode(500, new { error = "Lỗi khi phân tích hàng loạt" });
        }
    }

    /// <summary>Báo cáo email phishing từ người dùng</summary>
    [HttpPost("report")]
    [ProducesResponseType(200)]
    public async Task<IActionResult> ReportPhishing([FromBody] PhishingReport report)
    {
        if (report == null)
            return BadRequest(new { error = "Dữ liệu báo cáo không hợp lệ" });

        report.ReporterIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        report.ReportedAt = DateTime.UtcNow;

        // TODO: Save to database
        _logger.LogWarning("PHISHING REPORTED: {Subject} from {Sender} by {IP}",
            report.EmailData?.Subject,
            report.EmailData?.Sender,
            report.ReporterIp);

        await Task.CompletedTask;
        return Ok(new
        {
            success = true,
            message = "Đã ghi nhận báo cáo. Cảm ơn bạn đã giúp bảo vệ cộng đồng!",
            reportId = Guid.NewGuid().ToString("N")[..8].ToUpper()
        });
    }

    /// <summary>Kiểm tra một URL có độc hại không</summary>
    [HttpPost("check-url")]
    [ProducesResponseType(200)]
    public IActionResult CheckUrl([FromBody] UrlCheckRequest request)
    {
        if (string.IsNullOrWhiteSpace(request?.Url))
            return BadRequest(new { error = "URL không hợp lệ" });

        var result = CheckSingleUrl(request.Url);
        return Ok(result);
    }

    /// <summary>Lấy thống kê hệ thống</summary>
    [HttpGet("stats")]
    [ProducesResponseType(typeof(SystemStats), 200)]
    public IActionResult GetStats()
    {
        var total = _systemStats.TotalAnalyzed;
        return Ok(new SystemStats
        {
            TotalAnalyzed = total,
            PhishingDetected = _systemStats.PhishingDetected,
            SuspiciousDetected = _systemStats.SuspiciousDetected,
            SafeDetected = _systemStats.SafeDetected,
            DetectionRate = total > 0 
                ? Math.Round((_systemStats.PhishingDetected + _systemStats.SuspiciousDetected) / (double)total * 100, 1)
                : 0,
            LastUpdated = DateTime.UtcNow
        });
    }

    /// <summary>Health check</summary>
    [HttpGet("health")]
    public IActionResult Health() => Ok(new
    {
        status = "Healthy",
        service = "PhishGuard Pro API",
        version = "2.0.0",
        timestamp = DateTime.UtcNow,
        uptime = Environment.TickCount64 / 1000 + "s"
    });

    private static string HashEmail(string? subject, string? sender) =>
        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(
            $"{subject?.Trim().ToLower()}|{sender?.Trim().ToLower()}"))
        .Replace("/", "_").Replace("+", "-")[..20];

    private static object CheckSingleUrl(string url)
    {
        var suspiciousTlds = new[] { ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top" };
        var isSuspicious = suspiciousTlds.Any(tld => url.Contains(tld));
        var hasIp = System.Text.RegularExpressions.Regex.IsMatch(url, @"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}");

        return new
        {
            url,
            status = hasIp ? "malicious" : (isSuspicious ? "suspicious" : "safe"),
            isIpAddress = hasIp,
            isSuspiciousDomain = isSuspicious,
            checkedAt = DateTime.UtcNow
        };
    }
}

public class UrlCheckRequest
{
    public string? Url { get; set; }
}

// Thread-safe stats counters
public partial class SystemStats
{
    internal long _totalAnalyzed;
    internal long _phishingDetected;
    internal long _suspiciousDetected;
    internal long _safeDetected;

    public long TotalAnalyzed { get => Interlocked.Read(ref _totalAnalyzed); set => _totalAnalyzed = value; }
    public long PhishingDetected { get => Interlocked.Read(ref _phishingDetected); set => _phishingDetected = value; }
    public long SuspiciousDetected { get => Interlocked.Read(ref _suspiciousDetected); set => _suspiciousDetected = value; }
    public long SafeDetected { get => Interlocked.Read(ref _safeDetected); set => _safeDetected = value; }
    public double DetectionRate { get; set; }
    public DateTime LastUpdated { get; set; }
}
