using System.Net.Sockets;
using System.Text.RegularExpressions;
using Whois;
using SslDomainChecker.Models;

namespace SslDomainChecker.Services;

public class DomainCheckService
{
    private readonly WhoisLookup _whois = new();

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

            // 2. For .tr domains: query whois.trabis.gov.tr directly via IANA referral
            if (domain.EndsWith(".tr"))
            {
                var trabisResult = await QueryTrabisAsync(domain);
                if (trabisResult != null)
                {
                    result.ExpireDate = trabisResult.Value.ToUniversalTime();
                    result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
                    return result;
                }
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

    private static async Task<DateTime?> QueryTrabisAsync(string domain)
    {
        try
        {
            // IANA refers .tr domains to whois.trabis.gov.tr
            var raw = await QueryWhoisServerAsync("whois.trabis.gov.tr", domain);

            // Response format: "Expires on..............: 2030-Mar-12."
            var match = Regex.Match(raw,
                @"Expires on[.\s]*:\s*(.+)",
                RegexOptions.IgnoreCase);

            if (!match.Success) return null;

            var raw2 = match.Groups[1].Value.Trim().TrimEnd('.');

            // Try multiple date formats
            var formats = new[]
            {
                "yyyy-MMM-dd", "yyyy-MM-dd", "dd.MM.yyyy",
                "dd-MMM-yyyy", "MM/dd/yyyy"
            };

            foreach (var fmt in formats)
            {
                if (DateTime.TryParseExact(raw2, fmt,
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None, out var dt))
                    return dt;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  [Debug] Trabis error: {ex.Message}");
        }

        return null;
    }

    private static async Task<string> QueryWhoisServerAsync(string server, string domain)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(server, 43);

        await using var stream = client.GetStream();
        await using var writer = new StreamWriter(stream) { AutoFlush = true };
        using var reader = new StreamReader(stream);

        await writer.WriteLineAsync(domain);
        return await reader.ReadToEndAsync();
    }
}