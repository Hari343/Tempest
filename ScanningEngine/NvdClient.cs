using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Tempest.ScanningEngine
{
    internal class NvdClient
    {
        private readonly HttpClient _http = new();
        private readonly string _baseUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
        private readonly string? _apiKey;

        public NvdClient(string? apiKey = null)
        {
            _apiKey = apiKey;

            if (!string.IsNullOrWhiteSpace(_apiKey))
            { 
                _http.DefaultRequestHeaders.Add("apiKey", _apiKey); 
            }
        }


        public async Task<List<Vulnerability>> FindCvesAsync(string cpe)
        {
            var results = (List<Vulnerability>)[];
            var startIndex = 0;
            var pageSize = 200;

            while (true)
            {
                var url =
                    _baseUrl + $"?cpeName={Uri.EscapeDataString(cpe)}" + $"&resultsPerPage={pageSize}" + $"&startIndex={startIndex}";

                using var response = await _http.GetAsync(url);

                // Some CVE may trigger 404 not found. So we will skip them
                if (!response.IsSuccessStatusCode)
                {
                    break;
                }

                using var stream = await response.Content.ReadAsStreamAsync();

                using var json = await JsonDocument.ParseAsync(stream);

                // Nvd JSON data parser
                var root = json.RootElement;
                var total = root.GetProperty("totalResults").GetInt32();
                var entries = root.GetProperty("vulnerabilities");

                foreach (var entry in entries.EnumerateArray())
                {
                    var cve = entry.GetProperty("cve");

                    if (cve.TryGetProperty("vulnStatus", out var status) && status.GetString() == "Rejected")
                    {
                        continue;
                    }

                    var description = "";

                    foreach (var d in cve.GetProperty("descriptions").EnumerateArray())
                    {
                        if (d.GetProperty("lang").GetString() == "en")
                        {
                            description = d.GetProperty("value").GetString() ?? "";
                            break;
                        }
                    }

                    var score = 0d;
                    var severity = "UNKNOWN";

                    if (cve.TryGetProperty("metrics", out var metrics) && metrics.TryGetProperty("cvssMetricV31", out var cvss) &&
                        cvss.GetArrayLength() > 0)
                    {
                        var data = cvss[0].GetProperty("cvssData");

                        score = data.GetProperty("baseScore").GetDouble();
                        severity = data.GetProperty("baseSeverity").GetString() ?? "UNKNOWN";
                    }

                    results.Add(new Vulnerability
                    {
                        CveId = cve.GetProperty("id").GetString() ?? "",
                        Description = description,
                        CvssScore = score,
                        Severity = severity,
                        Cpe = cpe,
                        Status = "Potential"
                    });
                }

                startIndex += entries.GetArrayLength();

                if (startIndex >= total || entries.GetArrayLength() == 0)
                {
                    break;
                }
            }

            return results;
        }
    }
}
