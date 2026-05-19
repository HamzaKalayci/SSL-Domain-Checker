using System.Net;
using System.Net.Mail;
using SslDomainChecker.Models;
using Telegram.Bot;
 
namespace SslDomainChecker.Services;
 
public class NotificationService
{
    private readonly AppSettings _settings;
 
    public NotificationService(AppSettings settings)
    {
        _settings = settings;
    }
 
    public async Task SendTelegramAsync(string message)
    {
        if (!_settings.Telegram.Enabled)
        {
            Console.WriteLine("  [Telegram] Disabled, skipping.");
            return;
        }
 
        try
        {
            var bot = new TelegramBotClient(_settings.Telegram.BotToken);
            await bot.SendMessage(
                chatId: _settings.Telegram.ChatId,
                text: message,
                parseMode: Telegram.Bot.Types.Enums.ParseMode.Html
            );
            Console.WriteLine("  ✅ Telegram notification sent.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  ❌ Telegram error: {ex.Message}");
        }
    }
 
    public async Task SendEmailAsync(string subject, string body)
    {
        if (!_settings.Email.Enabled)
        {
            Console.WriteLine("  [Email] Disabled, skipping.");
            return;
        }
 
        try
        {
            var cfg = _settings.Email;
 
            using var smtp = new SmtpClient(cfg.SmtpServer, cfg.SmtpPort)
            {
                EnableSsl = true,
                Credentials = new NetworkCredential(cfg.SenderEmail, cfg.SenderPassword)
            };
 
            var mail = new MailMessage
            {
                From = new MailAddress(cfg.SenderEmail),
                Subject = subject,
                Body = body,
                IsBodyHtml = false
            };
 
            foreach (var recipient in cfg.RecipientEmails)
                mail.To.Add(recipient);
 
            await smtp.SendMailAsync(mail);
            Console.WriteLine($"  ✅ Email sent to {cfg.RecipientEmails.Count} recipient(s).");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  ❌ Email error: {ex.Message}");
        }
    }
}
 