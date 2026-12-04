using System;
using System.Linq;
using System.Xml.Linq;

namespace Tempest.ScanningEngine.Nmap
{
    internal class NmapOutputParser
    {
        private static string? FormatUptime(long? seconds)
        {
            if (seconds is null) return null;
            var span = TimeSpan.FromSeconds(seconds.Value);
            return $"{(int)span.TotalDays}d {span.Hours}h {span.Minutes}m";
        }

        public static NmapResult Parse(string nmapXmlResult)
        {
            var doc = XDocument.Parse(nmapXmlResult);

            var root = doc.Root;
            if (root == null || root.Name.LocalName != "nmaprun")
            {
                throw new ArgumentException("Provided XML is not a valid Nmap output.");
            }

            var result = new NmapResult
            {
                Args = (string)root.Attribute("args"),
                NmapVersion = (string)root.Attribute("version"),
                RuntimeInSeconds = (string)root.Element("runstats").Element("finished").Attribute("elapsed"),
                Hosts = [.. (from host in doc.Descendants("host")
                                select new NmapHost
                                {
                                    IpAddress = (string)host.Elements("address")
                                                    .FirstOrDefault(a => (string)a.Attribute("addrtype") == "ipv4")?
                                                    .Attribute("addr"),

                                    Hostname = (string)host.Descendants("hostname").FirstOrDefault()?.Attribute("name") ?? "Unknown",
                                    Status = (string)host.Element("status")?.Attribute("state"),
                                    OperatingSystem = (string?)host.Descendants("osmatch").FirstOrDefault()?.Attribute("name") ?? (string?)host.Descendants("osclass").FirstOrDefault()?.Attribute("osfamily"),
                                    Uptime = FormatUptime((long?)host.Element("uptime")?.Attribute("seconds")),

                                // Extract only open ports
                                    OpenPorts = [.. (from port in host.Descendants("port")
                                                 where (string)port.Element("state")?.Attribute("state") == "open"
                                                 let service = port.Element("service")
                                                 select new NmapPort
                                                 {
                                                     PortNumber = (int)port.Attribute("portid"),
                                                     Protocol = (string)port.Attribute("protocol"),
                                                     State = (string)port.Element("state")?.Attribute("state"),
                                                     ServiceName = (string)service?.Attribute("name"),
                                                     Product = (string)service?.Attribute("product"),
                                                     Version = (string)service?.Attribute("version"),
                                                     Cpe = (string)service?.Element("cpe")
                                                 })]
                                })]
            };

            return result;
        }
    }
}
