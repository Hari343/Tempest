using System;
using System.Collections.Generic;
using System.Text;
using Tempest.ScanningEngine.Nmap;

namespace Tempest.ScanningEngine
{
    internal class Scanner
    {
        private readonly NmapInterface nmapInterface = new();
        private readonly NvdClient _nvdClient = new();

        public async Task<Dictionary<NmapHost, List<Vulnerability>>> StandardScanAsync(string[] ipAddresses)
        {
            var nmapResult = await nmapInterface.ScanAsync(ipAddresses);
            var hostVulnerabilityMap = (Dictionary<NmapHost, List<Vulnerability>>)[];

            foreach (var host in nmapResult.Hosts)
            {
                hostVulnerabilityMap[host] = await AnalyzeAsync(host.OpenPorts);
            }

            return hostVulnerabilityMap;
        }

        private async Task<List<Vulnerability>> AnalyzeAsync(IEnumerable<NmapPort> ports)
        {
            var results =  (List<Vulnerability>)[];

            foreach (var port in ports)
            {
                if (!port.State.Equals("open", StringComparison.OrdinalIgnoreCase))
                { 
                    continue;
                }

                var cpe = port.Cpe;
                if (cpe == null || cpe == string.Empty)
                {
                    continue;
                }
                // NVD requires valid cpe2.3 name. Nmap sometimes will give old cpe names. So explicitly convert.
                cpe = Utils.ToCpe23(cpe);

                if (!cpe.StartsWith("cpe:2.3:"))
                {
                    continue;
                }

                var matches = await _nvdClient.FindCvesAsync(cpe);

                foreach (var match in matches)
                {
                    match.Port = port.PortNumber;
                    match.Service = port.ServiceName;
                }

                results.AddRange(matches);
              
            }

            return results;
        }
    }
}
