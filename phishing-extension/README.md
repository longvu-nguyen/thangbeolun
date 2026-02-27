# 🛡️ PhishGuard Pro - Gmail Security Extension

Extension Chrome phát hiện phishing email thời gian thực với backend ASP.NET C#.

---

## ✨ TÍNH NĂNG

### 🔄 Tự động (không cần click)
- **Quét hộp thư tự động** — Khi mở Gmail, tất cả email được quét và hiển thị badge màu ngay lập tức
- **Thanh bảo mật cố định** — Luôn hiển thị trên đầu Gmail với số liệu thống kê thời gian thực
- **Banner phân tích inline** — Khi mở email, banner kết quả xuất hiện ngay trên nội dung

### 🔍 Phân tích đa tầng
- ✅ Kiểm tra từ khóa phishing (tiếng Việt + tiếng Anh)  
- ✅ Phân tích người gửi (domain giả mạo, email miễn phí dùng giả ngân hàng...)
- ✅ Kiểm tra tất cả liên kết trong email (IP URL, domain .tk .ml...)
- ✅ Phát hiện ngôn ngữ đe dọa/tạo áp lực
- ✅ Phát hiện giả mạo tổ chức (ngân hàng, PayPal, Google...)

### 🎨 Giao diện trực quan
- Badge màu trực tiếp trên từng email trong hộp thư: 🟢 AN TOÀN / 🟠 ĐÁNG NGỜ / 🔴 PHISHING
- Panel chi tiết với điểm rủi ro, danh sách mối đe dọa, và phân tích link
- Popup extension với thống kê và cài đặt
- Thông báo browser cho email nguy hiểm

---

## 🗂️ CẤU TRÚC DỰ ÁN

```
phishing-extension/
├── extension/                    # Chrome Extension
│   ├── manifest.json             # Extension manifest v3
│   ├── background.js             # Service worker
│   ├── content/
│   │   ├── content.js            # Gmail injection script
│   │   └── content.css           # Styles (Space Grotesk)
│   └── popup/
│       ├── popup.html            # Extension popup UI
│       └── popup.js              # Popup logic
│
└── backend/                      # ASP.NET C# API
    ├── PhishGuard.Api.csproj
    ├── Program.cs                 # Entry point, DI, CORS
    ├── Models/
    │   └── EmailModels.cs         # Request/Response models
    ├── Services/
    │   └── PhishingAnalysisService.cs  # Core analysis engine
    └── Controllers/
        └── PhishingController.cs  # API endpoints
```

---

## 🚀 CÀI ĐẶT

### 1. Chạy Backend ASP.NET C#

**Yêu cầu:** .NET 8 SDK  
```bash
cd backend
dotnet restore
dotnet run
```

Backend chạy tại: `http://localhost:5001`  
Swagger UI: `http://localhost:5001/swagger`

### 2. Cài Extension Chrome

1. Mở Chrome → `chrome://extensions/`
2. Bật **Developer mode** (góc trên phải)
3. Click **"Load unpacked"**
4. Chọn thư mục `extension/`
5. Extension được cài ✅

### 3. Sử dụng

1. Mở `https://mail.google.com`
2. Thanh bảo mật xuất hiện ngay đầu trang
3. Tất cả email trong hộp thư được quét tự động
4. Badge màu hiển thị mức độ an toàn từng email
5. Click badge hoặc nút "Chi tiết" để xem phân tích đầy đủ

---

## 🔌 API ENDPOINTS

| Method | Endpoint | Mô tả |
|--------|----------|-------|
| `POST` | `/api/phishing/analyze` | Phân tích một email |
| `POST` | `/api/phishing/analyze-batch` | Phân tích hàng loạt (tối đa 50) |
| `POST` | `/api/phishing/report` | Báo cáo email phishing |
| `POST` | `/api/phishing/check-url` | Kiểm tra một URL |
| `GET`  | `/api/phishing/stats` | Thống kê hệ thống |
| `GET`  | `/api/phishing/health` | Health check |

### Request mẫu - Phân tích email:
```json
POST /api/phishing/analyze
{
  "sender": "security@paypal.com.hacker.tk",
  "subject": "URGENT: Verify your account immediately!",
  "body": "Click here to verify your account or it will be suspended...",
  "links": ["http://192.168.1.1/login", "https://paypal.com.fake.xyz/secure"]
}
```

### Response:
```json
{
  "riskLevel": "PHISHING",
  "riskPercent": 85,
  "analyzedBy": "server",
  "threats": [
    { "type": "keyword", "text": "verify your account", "severity": "high" },
    { "type": "domain", "text": "paypal.com.hacker.tk", "severity": "high" },
    { "type": "link", "text": "http://192.168.1.1/login", "severity": "high" }
  ],
  "summary": "Email này có nguy cơ phishing CAO (85%)..."
}
```

---

## ⚙️ NÂNG CẤP (Tùy chọn)

### Thêm Database (EF Core)
```csharp
builder.Services.AddDbContext<PhishGuardDbContext>(opt =>
    opt.UseSqlServer(connectionString));
```

### Tích hợp Google Safe Browsing API
```csharp
// Trong PhishingAnalysisService.cs
private async Task<bool> CheckGoogleSafeBrowsing(string url)
{
    var apiKey = _config["GoogleSafeBrowsing:ApiKey"];
    // ... gọi API
}
```

### Thêm ML.NET để phân tích AI
```xml
<PackageReference Include="Microsoft.ML" Version="3.0.0" />
```

---

## 🛠️ TROUBLESHOOTING

**Extension không hiện badge:**
- Kiểm tra backend đang chạy tại `localhost:5001`
- Kiểm tra Console (F12) trong Gmail

**CORS error:**
- Mở `Program.cs`, kiểm tra `SetIsOriginAllowed(_ => true)` đã được bật

**Backend không khởi động:**
- Chạy `dotnet restore` trước
- Đảm bảo port 5001 không bị chiếm

---

Made with ❤️ | PhishGuard Pro v2.0 | ASP.NET C# + Chrome Extension
