using System.Text.RegularExpressions;
using Whois;
using SslDomainChecker.Models;

namespace SslDomainChecker.Services;

public class DomainCheckService
{
    private readonly WhoisLookup _whois = new();
    private readonly HttpClient _http = new HttpClient();

    public DomainCheckService()
    {
        _http.DefaultRequestHeaders.Add("User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
    }

    public async Task<CheckResult> CheckAsync(string domain)
    {
        var result = new CheckResult
        {
            Domain = domain,
            Type = CheckType.Domain
        };

        try
        {
           
            var response = await _whois.LookupAsync(domain);
            if (response?.Expiration != null)
            {
                result.ExpireDate = response.Expiration.Value.ToUniversalTime();
                result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
                return result;
            }

            var ruleway = await TryRulewayScrapingAsync(domain);
            if (ruleway != null)
            {
                result.ExpireDate = ruleway.Value.ToUniversalTime();
                result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
                return result;
            }

            result.HasError = true;
            result.ErrorMessage = "Expiration date not found.";
        }
        catch (Exception ex)
        {
            result.HasError = true;
            result.ErrorMessage = ex.Message;
        }

        return result;
    }

    private async Task<DateTime?> TryRulewayScrapingAsync(string domain)
    {
        try
        {
            var html = await _http.GetStringAsync(
                $"https://metrics.ruleway.com/analyze/ssl?url={domain}");

           
            var match = Regex.Match(html,
                @"Domain Kayıt Bitiş[\s\S]*?(\d{2}\.\d{2}\.\d{4})",
                RegexOptions.IgnoreCase);

            if (match.Success)
            {
                var raw = match.Groups[1].Value.Trim();
                if (DateTime.TryParseExact(raw, "dd.MM.yyyy",
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None, out var dt))
                    return dt;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  [Debug] Ruleway scraping error: {ex.Message}");
        }

        return null;
    }
}