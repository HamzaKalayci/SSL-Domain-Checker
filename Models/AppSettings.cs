namespace SslDomainChecker.Models;
 
public class AppSettings
{
    public int WarningDays { get; set; } = 10;
    public int CheckIntervalMinutes { get; set; } = 30;
    public List<DomainEntry> Domains { get; set; } = new();
    public TelegramSettings Telegram { get; set; } = new();
    public EmailSettings Email { get; set; } = new();
}
 
public class DomainEntry
{
    public string Host { get; set; } = string.Empty;
    public bool CheckSsl { get; set; } = true;
    public bool CheckDomain { get; set; } = true;
}
 
public class TelegramSettings
{
    public bool Enabled { get; set; } = true;
    public string BotToken { get; set; } = string.Empty;
    public string ChatId { get; set; } = string.Empty;
}
 
public class EmailSettings
{
    public bool Enabled { get; set; } = true;
    public string SmtpServer { get; set; } = string.Empty;
    public int SmtpPort { get; set; } = 587;
    public string SenderEmail { get; set; } = string.Empty;
    public string SenderPassword { get; set; } = string.Empty;
    public List<string> RecipientEmails { get; set; } = new();
}
 