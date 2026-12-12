namespace CryptoFixture;

using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;

/// <summary>
/// The entrypoint of the .NET sources: a minimal web application whose
/// upload route calls the handler, and the correct seal runs on a
/// scheduled export.
/// </summary>
public static class Program
{
    public static void Main(string[] args)
    {
        var app = WebApplication.CreateBuilder(args).Build();
        app.MapPost("/upload", (string owner, string password) => UploadHandler.Handle(owner, password));
        app.MapGet("/export", () => ExportSealer.Seal(RandomNumberGenerator.GetBytes(32), new byte[16]));
        app.Run();
    }
}
