using System;
using System.Collections.Generic;
using System.Text;

namespace Tempest.ScanningEngine.Nmap
{
    internal class NmapResult
    {
        public string Args { get; set; }
        public string NmapVersion { get; set; }
        public string RuntimeInSeconds { get; set; }
        public List<NmapHost> Hosts { get; set; } = [];
    }

    internal class NmapHost
    {
        public string IpAddress { get; set; }
        public string Hostname { get; set; }
        public string Status { get; set; }
        public string? OperatingSystem { get; set; }
        public string? Uptime { get; set; }
        public List<NmapPort> OpenPorts { get; set; } = [];
    }

    internal class NmapPort
    {
        public int PortNumber { get; set; }
        public string Protocol { get; set; }
        public string State { get; set; }
        public string ServiceName { get; set; }
        public string Product { get; set; }
        public string Version { get; set; }
        public string Cpe { get; set; }
    }
}
