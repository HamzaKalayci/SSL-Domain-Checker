using System.Net.Sockets;
using System.Text.Json;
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
            // 1. Try standard WHOIS library first
            var response = await _whois.LookupAsync(domain);
            if (response?.Expiration != null)
            {
                result.ExpireDate = response.Expiration.Value.ToUniversalTime();
                result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
                return result;
            }

            // 2. Try whois.com HTML scraping (works for .tr domains)
            var scraped = await TryScrapeWhoisComAsync(domain);
            if (scraped != null)
            {
                result.ExpireDate = scraped.Value.ToUniversalTime();
                result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
                return result;
            }

            // 3. Try RDAP universal fallback
            var rdap = await TryRdapAsync(domain);
            if (rdap != null)
            {
                result.ExpireDate = rdap.Value.ToUniversalTime();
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

    private async Task<DateTime?> TryScrapeWhoisComAsync(string domain)
    {
        try
        {
            var html = await _http.GetStringAsync($"https://www.whois.com/whois/{domain}");

            // whois.com shows expiry in a <div class="df-value"> after "Expiration Date"
            var patterns = new[]
            {
                @"Expir\w+\s*Date[^<]*<[^>]+>([^<]+)<",
                @"Expiry\s*Date[^<]*<[^>]+>([^<]+)<",
                @"Registry Expiry Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})",
                @"Expiration Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"
            };

            foreach (var pattern in patterns)
            {
                var match = Regex.Match(html, pattern, RegexOptions.IgnoreCase);
                if (!match.Success) continue;

                var raw = match.Groups[1].Value.Trim()
                    .Replace("T", " ").Replace("Z", "")
                    .Split('.')[0].Trim();

                var formats = new[]
                {
                    "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd",
                    "dd.MM.yyyy", "dd-MMM-yyyy", "MM/dd/yyyy"
                };

                foreach (var fmt in formats)
                {
                    if (DateTime.TryParseExact(raw, fmt,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var date))
                        return date;
                }
            }
        }
        catch { }

        return null;
    }

    private async Task<DateTime?> TryRdapAsync(string domain)
    {
        try
        {
            var urls = new[]
            {
                $"https://rdap.org/domain/{domain}",
                $"https://rdap.verisign.com/com/v1/domain/{domain}"
            };

            foreach (var url in urls)
            {
                try
                {
                    var json = await _http.GetStringAsync(url);
                    using var doc = JsonDocument.Parse(json);

                    if (doc.RootElement.TryGetProperty("events", out var events))
                    {
                        foreach (var ev in events.EnumerateArray())
                        {
                            if (ev.TryGetProperty("eventAction", out var action) &&
                                action.GetString() == "expiration" &&
                                ev.TryGetProperty("eventDate", out var date))
                            {
                                if (DateTime.TryParse(date.GetString(), out var dt))
                                    return dt;
                            }
                        }
                    }
                }
                catch { }
            }
        }
        catch { }

        return null;
    }
}