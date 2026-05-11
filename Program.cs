using Telegram.Bot;
using Telegram.Bot.Types;
using VirusTotalNet;
using VirusTotalNet.Results;
using System.Security.Cryptography;

// 1. Төменге Телеграм токеніңді жаз
var botClient = new TelegramBotClient("8594486780:AAFv2VqBJT1NvaNgF7aLIIxk1aY4Z-3y55c");
// 2. Төменге VirusTotal-дан алған API кілтіңді мұқият қой
var vt = new VirusTotal("070e30907961e07be107467e09f824cf7ccfae5bf30d5d7560bdb348b3b173a9");

Console.WriteLine("SafeNet Антивирус боты іске қосылды...");

using var cts = new CancellationTokenSource();

botClient.StartReceiving(
    updateHandler: async (bot, update, ct) => {
        if (update.Message is { Document: { } doc } && (doc.FileName?.EndsWith(".apk") ?? false)) {
            await bot.SendMessage(update.Message.Chat.Id, "Файлды талдап жатырмын, күте тұрыңыз...", cancellationToken: ct);

            try {
                // 1. Файлды жүктеп алу (Жаңа нұсқа бойынша)
                using var stream = new MemoryStream();
                var file = await bot.GetFile(doc.FileId, ct);
                await bot.DownloadFile(file.FilePath!, stream, ct);
                
                // 2. Файлдың SHA256 хэшін есептеу
                byte[] fileBytes = stream.ToArray();
                byte[] hashBytes = SHA256.HashData(fileBytes);
                string fileHash = BitConverter.ToString(hashBytes).Replace("-", "");

                // 3. VirusTotal-дан тексеру
                FileReport report = await vt.GetFileReportAsync(fileHash);

                if (report != null && report.Positives > 0) {
                    await bot.SendMessage(update.Message.Chat.Id, $"⚠️ ҚАУІПТІ! {report.Positives} антивирус бұл файлдан қауіп тапты!", cancellationToken: ct);
                } else {
                    await bot.SendMessage(update.Message.Chat.Id, "✅ ТАЗА! VirusTotal базасында ешқандай қауіп анықталмаған.", cancellationToken: ct);
                }
            }
            catch (Exception ex) {
                await bot.SendMessage(update.Message.Chat.Id, "Тексеру кезінде қате шықты: " + ex.Message, cancellationToken: ct);
            }
        }
        else if (update.Message?.Text != null) {
            await bot.SendMessage(update.Message.Chat.Id, "Маған тексеру үшін .apk файлын жіберіңіз.", cancellationToken: ct);
        }
    },
    errorHandler: async (bot, ex, ct) => {
        Console.WriteLine("Қате: " + ex.Message);
        await Task.CompletedTask;
    },
    cancellationToken: cts.Token
);

await Task.Delay(-1);