using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using SslDomainChecker.Models;
 
namespace SslDomainChecker.Services;
 
public class SslCheckService
{
    public async Task<CheckResult> CheckAsync(string host)
    {
        var result = new CheckResult
        {
            Domain = host,
            Type = CheckType.SSL
        };
 
        try
        {
            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(host, 443);
 
            using var sslStream = new SslStream(tcpClient.GetStream(), false,
                (sender, cert, chain, errors) => true);
 
            await sslStream.AuthenticateAsClientAsync(host);
 
            var cert = new X509Certificate2(sslStream.RemoteCertificate!);
            result.ExpireDate = cert.NotAfter.ToUniversalTime();
            result.DaysLeft = (int)(result.ExpireDate.Value - DateTime.UtcNow).TotalDays;
        }
        catch (Exception ex)
        {
            result.HasError = true;
            result.ErrorMessage = ex.Message;
        }
 
        return result;
    }
}
 