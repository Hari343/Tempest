using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;

namespace Tempest.ScanningEngine.Nmap
{
    internal class NmapInterface
    {
        private readonly NmapCommandGenerator commandGenerator = new();
        // private readonly NmapOutputParser outputParser = new();

        public async Task<NmapResult> ScanAsync(string[] targets)
        {
            var command = commandGenerator.StandardCommand(targets);
            var processInfo = new ProcessStartInfo
            {
                FileName = "nmap",
                Arguments = command,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var process = Process.Start(processInfo);
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            var output = await stdout;
            var error = await stderr;
            if (process.ExitCode != 0)
            {
                throw new Exception($"Nmap Error: {error}");
            }

            return NmapOutputParser.Parse(output);
        }
    }
}
