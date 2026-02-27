// =============================================
// PhishGuard Pro - ASP.NET C# Entry Point
// =============================================

using PhishGuard.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// Services
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new() 
    { 
        Title = "PhishGuard Pro API", 
        Version = "v2.0",
        Description = "🛡️ API phát hiện phishing email cho Chrome Extension Gmail"
    });
});

// Memory cache for performance
builder.Services.AddMemoryCache(options =>
{
    options.SizeLimit = 1024; // Max 1024 cached items
});

// Register analysis service
builder.Services.AddSingleton<IPhishingAnalysisService, PhishingAnalysisService>();

// CORS for Chrome Extension
builder.Services.AddCors(options =>
{
    options.AddPolicy("ChromeExtension", policy =>
    {
        policy
            .WithOrigins(
                "chrome-extension://",
                "https://mail.google.com",
                "http://localhost:3000"
            )
            .AllowAnyMethod()
            .AllowAnyHeader()
            .SetIsOriginAllowed(_ => true); // Allow all origins in dev
    });
});

// Logging
builder.Logging.AddConsole();
builder.Logging.SetMinimumLevel(LogLevel.Information);

var app = builder.Build();

// Middleware pipeline
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "PhishGuard Pro API v2.0");
        c.RoutePrefix = "swagger";
        c.DocumentTitle = "PhishGuard Pro API";
    });
}

app.UseCors("ChromeExtension");
app.UseRouting();
app.MapControllers();

// Root endpoint
app.MapGet("/", () => Results.Redirect("/swagger"));
app.MapGet("/api/health", () => new
{
    status = "Healthy",
    message = "PhishGuard Pro API đang chạy 🛡️",
    version = "2.0.0",
    timestamp = DateTime.UtcNow
});

Console.WriteLine("🛡️  PhishGuard Pro API đang chạy tại http://localhost:5001");
Console.WriteLine("📖 Swagger UI: http://localhost:5001/swagger");
Console.WriteLine("✅ CORS đã cấu hình cho Gmail Extension");

app.Run("http://localhost:5001");
