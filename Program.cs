using Microsoft.Extensions.Configuration;
using SslDomainChecker.Models;
using SslDomainChecker.Services;
 

var config = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false)
    .Build();
 
var settings = config.GetSection("Settings").Get<AppSettings>()
    ?? throw new Exception("Failed to load appsettings.json!");
 
var sslChecker = new SslCheckService();
var domainChecker = new DomainCheckService();
var notifier = new NotificationService(settings);
 
Console.WriteLine("====================================");
Console.WriteLine("  SslDomainChecker Started");
Console.WriteLine($"  Check interval: {settings.CheckIntervalMinutes} minutes");
Console.WriteLine("====================================\n");
 
// Main loop
while (true)
{
    Console.WriteLine($"[{DateTime.Now:dd.MM.yyyy HH:mm}] Running checks...\n");
 
    var warnings = new List<CheckResult>();
 
    foreach (var entry in settings.Domains)
    {
        Console.WriteLine($"🔍 {entry.Host}");
 
        if (entry.CheckSsl)
        {
            Console.Write("  [SSL]    ");
            var sslResult = await sslChecker.CheckAsync(entry.Host);
            Console.WriteLine(sslResult.StatusText);
            if (sslResult.IsWarning(settings.WarningDays))
                warnings.Add(sslResult);
        }
        else
        {
            Console.WriteLine("  [SSL]    Skipped (disabled)");
        }
 
        var isIp = System.Net.IPAddress.TryParse(entry.Host, out _);
        if (entry.CheckDomain && !isIp)
        {
            Console.Write("  [Domain] ");
            var domainResult = await domainChecker.CheckAsync(entry.Host);
            Console.WriteLine(domainResult.StatusText);
            if (domainResult.IsWarning(settings.WarningDays))
                warnings.Add(domainResult);
        }
        else if (isIp)
        {
            Console.WriteLine("  [Domain] Skipped (IP address)");
        }
        else
        {
            Console.WriteLine("  [Domain] Skipped (disabled)");
        }
 
        Console.WriteLine();
    }
 
 
    if (warnings.Count == 0)
    {
        Console.WriteLine("All domains and certificates are up to date. No notification sent.");
    }
    else
    {
        Console.WriteLine($"{warnings.Count} warning(s) found! Sending notifications...\n");
        var message = BuildMessage(warnings, settings.WarningDays);
        await notifier.SendTelegramAsync(message);
        await notifier.SendEmailAsync("SSL/Domain Expiry Warning", message);
    }
 
    Console.WriteLine($"\nNext check in {settings.CheckIntervalMinutes} minutes...");
    Console.WriteLine("====================================\n");
 
    await Task.Delay(TimeSpan.FromMinutes(settings.CheckIntervalMinutes));
}
 
static string BuildMessage(List<CheckResult> warnings, int warningDays)
{
    var sb = new System.Text.StringBuilder();
    sb.AppendLine($"SSL/Domain Expiry Warning - {DateTime.Now:dd.MM.yyyy}");
    sb.AppendLine($"Records expiring within {warningDays} days:\n");
 
    foreach (var w in warnings)
    {
        var icon = w.Type == CheckType.SSL ? "🔒" : "🌐";
        var type = w.Type == CheckType.SSL ? "SSL Certificate" : "Domain";
        sb.AppendLine($"{icon} {w.Domain} - {type}");
        sb.AppendLine($"   Expires: {w.ExpireDate:dd.MM.yyyy} ({w.DaysLeft} days left)");
        sb.AppendLine();
    }
 
    sb.AppendLine("Please renew the above records as soon as possible.");
    return sb.ToString();
}