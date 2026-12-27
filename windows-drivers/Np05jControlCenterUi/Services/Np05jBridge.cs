using System.Diagnostics;

namespace Np05jControlCenterUi.Services;

public sealed class Np05jBridge
{
    private readonly string _ctlPath;

    public Np05jBridge(string? ctlPath = null)
    {
        _ctlPath = ctlPath ?? Path.Combine(AppContext.BaseDirectory, "np05jctl.exe");
    }

    public async Task<string> RunAsync(string arguments, int timeoutMs = 8000)
    {
        if (!File.Exists(_ctlPath))
        {
            return $"[ERR] np05jctl.exe not found at {_ctlPath}";
        }

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = _ctlPath,
                    Arguments = arguments,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                }
            };
            proc.Start();
            using var cts = new CancellationTokenSource(timeoutMs);
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);
            var stdout = await stdoutTask;
            var stderr = await stderrTask;
            return string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : $"{stdout.Trim()}\n{stderr.Trim()}";
        }
        catch (Exception ex)
        {
            return $"[ERR] {ex.Message}";
        }
    }
}
