using System;
using System.Collections.Generic;
using System.Text;

namespace Tempest.ScanningEngine.Nmap
{
    internal class NmapCommand
    {
        private readonly StringBuilder baseCommand = new();

        public string Build()
        {
            return baseCommand.ToString();
        }

        public NmapCommand ExcludeHosts(string[] hosts)
        {
            baseCommand.Append("--exclude ");
            foreach (var host in hosts)
            {
                baseCommand.Append(host + ",");
            }

            if (hosts.Length > 0)
            {
                baseCommand.Length--; // to remove the last ","
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand ListScan()
        {
            baseCommand.Append("-sL ");
            return this;
        }

        public NmapCommand PingScan()
        {
            baseCommand.Append("-sn ");
            return this;
        }

        public NmapCommand NoHostDiscovery()
        {
            baseCommand.Append("-Pn ");
            return this;
        }

        public NmapCommand SynDiscovery(int[] ports = null)
        {
            
            baseCommand.Append("-PS");
            
            if (ports != null)
            {
                foreach (var port in ports)
                {
                    baseCommand.Append(port + ",");
                }
                baseCommand.Length--;
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand AckDiscovery(int[] ports = null)
        {

            baseCommand.Append("-PA");

            if (ports != null)
            {
                foreach (var port in ports)
                {
                    baseCommand.Append(port + ",");
                }
                baseCommand.Length--;
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand UdpDiscovery(int[] ports = null)
        {

            baseCommand.Append("-PU");

            if (ports != null)
            {
                foreach (var port in ports)
                {
                    baseCommand.Append(port + ",");
                }
                baseCommand.Length--;
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand SctpDiscovery(int[] ports = null)
        {

            baseCommand.Append("-PY");

            if (ports != null)
            {
                foreach (var port in ports)
                {
                    baseCommand.Append(port + ",");
                }
                baseCommand.Length--;
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand EchoProbe()
        {
            baseCommand.Append("-PE ");
            return this;
        }

        public NmapCommand TimestampProbe()
        {
            baseCommand.Append("-PP ");
            return this;
        }
        public NmapCommand NetmaskProbe()
        {
            baseCommand.Append("-PM ");
            return this;
        }

        public NmapCommand IPProtocolPing()
        {
            // Support for specific protocol versions will be added later.
            baseCommand.Append("-PO ");
            return this;
        }

        public NmapCommand ResolveDNS(int resolve = -1)
        {
            if (resolve != -1)
            {
                if (resolve > 0)
                {
                    // Always resolve DNS
                    baseCommand.Append("-R ");
                }
                else
                {
                    // Don't resolve DNS
                    baseCommand.Append("-n ");
                }
            }
            return this;
        }

        public NmapCommand Traceroute()
        {
            baseCommand.Append("--traceroute ");
            return this;


        }

        public NmapCommand SynScan()
        {
            baseCommand.Append("-sS ");
            return this;
        }

        public NmapCommand ConnectScan()
        {
            baseCommand.Append("-sT ");
            return this;
        }

        public NmapCommand AckScan()
        {
            baseCommand.Append("-sA ");
            return this;
        }

        public NmapCommand WindowScan()
        {
            baseCommand.Append("-sW ");
            return this;
        }

        public NmapCommand UdpScan()
        {
            baseCommand.Append("-sU ");
            return this;
        }

        public NmapCommand NullScan()
        {
            baseCommand.Append("-sN ");
            return this;
        }

        public NmapCommand FinScan()
        {
            baseCommand.Append("-sF ");
            return this;
        }

        public NmapCommand XmasScan()
        {
            baseCommand.Append("-sX ");
            return this;
        }

        public NmapCommand TcpScanFlags(string[] flags)
        {
            baseCommand.Append("--scanflags ");
            if (flags.Length != 0)
            {
                foreach(var flag in flags)
                {
                    baseCommand.Append(flag + ",");
                }
                baseCommand.Length--;
            }

            baseCommand.Append(' ');
            return this;
        }

        public NmapCommand Ports(string[] ports)
        {
            baseCommand.Append("-p ");
            if (ports.Length != 0)
            {
                foreach (var port in ports)
                {
                    baseCommand.Append(port + ",");
                }
                baseCommand.Length--;
            }
            return this;
        }

        public NmapCommand FastMode()
        {
            baseCommand.Append("-F ");
            return this;
        }

        public NmapCommand SequentialPortScan()
        {
            baseCommand.Append("-r ");
            return this;
        }

        public NmapCommand DetectServiceVersions()
        {
            baseCommand.Append("-sV ");
            return this;
        }

        public NmapCommand ScriptScan()
        {
            baseCommand.Append("-sC ");
            return this;
        }

        public NmapCommand DetectOs()
        {
            baseCommand.Append("-O ");
            return this;
        }

        public NmapCommand SetTimeTemplate(int templateNo)
        {
            baseCommand.Append($"-T {templateNo} ");
            return this;
        }

        public NmapCommand XmlOutput(string? fileName = null)
        {
            baseCommand.Append(fileName != null ? $"-oX {fileName} " : "-oX - ");
            return this;
        }

        public NmapCommand Verbose()
        {
            baseCommand.Append("-v ");
            return this;
        }

        public NmapCommand Standard()
        {
            baseCommand.Append("-A ");
            return this;
        }

        public NmapCommand VersionLite()
        {
            baseCommand.Append("--version-light ");
            return this;
        }

        public NmapCommand Targets(string[] targets)
        {
            foreach(var target in targets)
            {
                baseCommand.Append(target + " ");
            }
            return this;
        }

    }
    internal class NmapCommandGenerator
    {
        public string StandardCommand(string[] targets)
        {
            var nmapCommand = new NmapCommand();
            return nmapCommand
                .SynScan()
                .DetectServiceVersions()
                .VersionLite()
                .Targets(targets)
                .XmlOutput()
                .Build();
        }
    }
}
