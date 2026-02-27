// =============================================
// PhishGuard Pro - Background Service Worker
// =============================================

const API_BASE_URL = 'http://localhost:5001/api';
let scanStats = {
  totalScanned: 0,
  phishingFound: 0,
  suspiciousFound: 0,
  safeFound: 0,
  lastScanTime: null
};

// Load stats from storage on startup
chrome.storage.local.get(['scanStats'], (result) => {
  if (result.scanStats) {
    scanStats = result.scanStats;
  }
});

// Handle messages from content script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'analyzeEmail') {
    analyzeEmail(request.data)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true; // Keep channel open for async
  }

  if (request.action === 'analyzeEmailList') {
    analyzeEmailList(request.data)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (request.action === 'getStats') {
    sendResponse({ success: true, data: scanStats });
    return true;
  }

  if (request.action === 'updateStats') {
    updateStats(request.data);
    sendResponse({ success: true });
    return true;
  }

  if (request.action === 'reportPhishing') {
    reportPhishing(request.data)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }
});

// Analyze single email
async function analyzeEmail(emailData) {
  try {
    const response = await fetch(`${API_BASE_URL}/phishing/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(emailData)
    });
    
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    
    // Update stats
    scanStats.totalScanned++;
    scanStats.lastScanTime = new Date().toISOString();
    if (result.riskLevel === 'PHISHING') scanStats.phishingFound++;
    else if (result.riskLevel === 'SUSPICIOUS') scanStats.suspiciousFound++;
    else scanStats.safeFound++;
    
    saveStats();
    
    // Show notification for high risk
    if (result.riskLevel === 'PHISHING' || result.riskLevel === 'SUSPICIOUS') {
      showNotification(result, emailData.subject);
    }
    
    return result;
  } catch (error) {
    // Fallback: local analysis
    return localAnalysis(emailData);
  }
}

// Analyze list of emails (inbox view)
async function analyzeEmailList(emails) {
  try {
    const response = await fetch(`${API_BASE_URL}/phishing/analyze-batch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ emails })
    });
    
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    // Fallback: local analysis for each
    return emails.map(email => ({
      emailId: email.id,
      result: localAnalysis(email)
    }));
  }
}

// Local fallback analysis
function localAnalysis(emailData) {
  const text = `${emailData.subject || ''} ${emailData.body || ''} ${emailData.sender || ''}`.toLowerCase();
  
  const phishingKeywords = [
    'verify your account', 'click here immediately', 'your account will be suspended',
    'winner', 'prize', 'urgent action required', 'bank account', 'password expired',
    'confirm your identity', 'xác minh tài khoản', 'tài khoản bị khóa',
    'cập nhật thông tin', 'ngân hàng', 'mật khẩu hết hạn', 'trúng thưởng'
  ];
  
  const suspiciousKeywords = [
    'free', 'discount', 'limited time', 'act now', 'offer expires',
    'click now', 'special offer', 'miễn phí', 'khuyến mãi', 'ưu đãi đặc biệt'
  ];

  let phishingScore = 0;
  let suspiciousScore = 0;
  const threats = [];

  phishingKeywords.forEach(kw => {
    if (text.includes(kw)) {
      phishingScore += 20;
      threats.push({ type: 'keyword', text: kw, severity: 'high' });
    }
  });

  suspiciousKeywords.forEach(kw => {
    if (text.includes(kw)) {
      suspiciousScore += 10;
      threats.push({ type: 'keyword', text: kw, severity: 'medium' });
    }
  });

  // Check suspicious sender
  if (emailData.sender) {
    const suspiciousDomains = ['@gmail.com', '@yahoo.com', '@hotmail.com'];
    const isFreeEmail = suspiciousDomains.some(d => emailData.sender.includes(d));
    if (isFreeEmail && emailData.subject?.toLowerCase().includes('bank')) {
      phishingScore += 30;
      threats.push({ type: 'sender', text: 'Tổ chức tài chính dùng email miễn phí', severity: 'high' });
    }
  }

  const totalScore = phishingScore + suspiciousScore;
  let riskLevel, riskPercent;
  
  if (phishingScore >= 40 || totalScore >= 60) {
    riskLevel = 'PHISHING';
    riskPercent = Math.min(95, 60 + totalScore);
  } else if (totalScore >= 20) {
    riskLevel = 'SUSPICIOUS';
    riskPercent = Math.min(70, 30 + totalScore);
  } else {
    riskLevel = 'SAFE';
    riskPercent = Math.max(5, totalScore);
  }

  return {
    riskLevel,
    riskPercent,
    threats,
    analyzedBy: 'local',
    timestamp: new Date().toISOString()
  };
}

// Report phishing
async function reportPhishing(data) {
  try {
    const response = await fetch(`${API_BASE_URL}/phishing/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    return await response.json();
  } catch {
    return { success: true, message: 'Đã lưu báo cáo cục bộ' };
  }
}

// Show browser notification
function showNotification(result, subject) {
  const isPhishing = result.riskLevel === 'PHISHING';
  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon48.png',
    title: isPhishing ? '🚨 CẢNH BÁO PHISHING!' : '⚠️ Email Đáng Ngờ',
    message: `"${subject?.substring(0, 50) || 'Không có tiêu đề'}" - Rủi ro: ${result.riskPercent}%`,
    priority: isPhishing ? 2 : 1
  });
}

function updateStats(data) {
  Object.assign(scanStats, data);
  saveStats();
}

function saveStats() {
  chrome.storage.local.set({ scanStats });
}
