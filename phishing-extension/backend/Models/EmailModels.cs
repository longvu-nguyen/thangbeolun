// =============================================
// PhishGuard Pro - Models
// =============================================

namespace PhishGuard.Api.Models;

/// <summary>Yêu cầu phân tích email đơn lẻ</summary>
public class EmailAnalysisRequest
{
    public string? Id { get; set; }
    public string? Sender { get; set; }
    public string? Subject { get; set; }
    public string? Body { get; set; }
    public List<string>? Links { get; set; }
    public string? Time { get; set; }
    public Dictionary<string, string>? Headers { get; set; }
}

/// <summary>Yêu cầu phân tích hàng loạt</summary>
public class BatchAnalysisRequest
{
    public List<EmailAnalysisRequest> Emails { get; set; } = new();
}

/// <summary>Kết quả phân tích email</summary>
public class EmailAnalysisResult
{
    public string? EmailId { get; set; }
    public RiskLevel RiskLevel { get; set; }
    public int RiskPercent { get; set; }
    public string AnalyzedBy { get; set; } = "server";
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public List<ThreatDetail> Threats { get; set; } = new();
    public List<LinkAnalysis> Links { get; set; } = new();
    public SenderAnalysis? Sender { get; set; }
    public ContentAnalysis? Content { get; set; }
    public string? Summary { get; set; }
}

/// <summary>Kết quả hàng loạt</summary>
public class BatchAnalysisResult
{
    public List<EmailBatchItem> Results { get; set; } = new();
    public int TotalScanned { get; set; }
    public int ThreatCount { get; set; }
    public DateTime ScanTime { get; set; } = DateTime.UtcNow;
}

public class EmailBatchItem
{
    public string? EmailId { get; set; }
    public EmailAnalysisResult Result { get; set; } = new();
}

/// <summary>Mức độ rủi ro</summary>
public enum RiskLevel
{
    SAFE = 0,
    SUSPICIOUS = 1,
    PHISHING = 2
}

/// <summary>Chi tiết mối đe dọa</summary>
public class ThreatDetail
{
    public string Type { get; set; } = string.Empty;
    public string Text { get; set; } = string.Empty;
    public string Severity { get; set; } = "medium"; // high, medium, low
    public string? Description { get; set; }
    public int Score { get; set; }
}

/// <summary>Phân tích liên kết</summary>
public class LinkAnalysis
{
    public string Url { get; set; } = string.Empty;
    public string Status { get; set; } = "safe"; // safe, suspicious, malicious
    public string? Reason { get; set; }
    public bool IsSuspiciousDomain { get; set; }
    public bool IsIpAddress { get; set; }
    public bool HasSuspiciousPath { get; set; }
}

/// <summary>Phân tích người gửi</summary>
public class SenderAnalysis
{
    public string Email { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public bool IsFreeEmailProvider { get; set; }
    public bool IsSuspiciousDomain { get; set; }
    public bool IsSpoofingOrganization { get; set; }
    public string? SpoofedOrganization { get; set; }
    public int TrustScore { get; set; } // 0-100
}

/// <summary>Phân tích nội dung</summary>
public class ContentAnalysis
{
    public bool HasUrgencyKeywords { get; set; }
    public bool HasCredentialRequests { get; set; }
    public bool HasMoneyRelated { get; set; }
    public bool HasThreatLanguage { get; set; }
    public bool HasExcessivePunctuation { get; set; }
    public List<string> FoundKeywords { get; set; } = new();
    public int LinkCount { get; set; }
    public int SuspiciousLinkCount { get; set; }
}

/// <summary>Báo cáo phishing</summary>
public class PhishingReport
{
    public string? EmailId { get; set; }
    public EmailAnalysisRequest? EmailData { get; set; }
    public DateTime ReportedAt { get; set; } = DateTime.UtcNow;
    public string? ReporterIp { get; set; }
}

/// <summary>Thống kê hệ thống</summary>
public class SystemStats
{
    public long TotalAnalyzed { get; set; }
    public long PhishingDetected { get; set; }
    public long SuspiciousDetected { get; set; }
    public long SafeDetected { get; set; }
    public double DetectionRate { get; set; }
    public DateTime LastUpdated { get; set; } = DateTime.UtcNow;
}
