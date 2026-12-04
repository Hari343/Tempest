using System;
using System.Collections.Generic;
using System.Text;

namespace Tempest
{
    internal static class Utils
    {
        public static string ToCpe23(string cpe)
        {
            if (string.IsNullOrWhiteSpace(cpe))
            {
                throw new ArgumentException("CPE cannot be empty.");
            }

            if (cpe.StartsWith("cpe:2.3:", StringComparison.Ordinal))
            {
                return cpe;
            }

            if (!cpe.StartsWith("cpe:/", StringComparison.Ordinal))
            {
                throw new ArgumentException("Invalid CPE 2.2 URI.");
            }

            var old = cpe[5..].Split(':');

            if (old.Length > 7)
            {
                throw new FormatException("Too many CPE components.");
            }

            // A formatted CPE 2.3 name contains 11 attributes.
            var fields = Enumerable.Repeat("*", 11).ToArray();

            // CPE 2.2: part, vendor, product, version,
            //          update, edition, language
            for (var i = 0; i < old.Length; i++)
            {
                if (i == 5 && old[i].StartsWith('~'))
                {
                    throw new NotSupportedException("Packed edition fields require full CPE parsing.");
                }

                fields[i] = ConvertCpeComponent(old[i]);
            }

            if (fields[0] != "a" && fields[0] != "o" && fields[0] != "h" && fields[0] != "*")
            {
                throw new FormatException("Invalid CPE part.");
            }

            return "cpe:2.3:" + string.Join(":", fields);
        }

        private static string ConvertCpeComponent(string value)
        {
            if (value.Length == 0)
            {
                return "*";
            }

            if (value == "-")
            {
                return "-";
            }

            // Reject URI wildcard forms requiring specialized parsing.
            if (value.Contains("%01", StringComparison.OrdinalIgnoreCase) || value.Contains("%02", StringComparison.OrdinalIgnoreCase))
            {
                throw new NotSupportedException("Encoded wildcard syntax is not supported.");
            }

            var decoded = Uri.UnescapeDataString(value);

            var result = new StringBuilder();

            foreach (var c in decoded)
            {
                if (char.IsLetterOrDigit(c) || c == '_')
                {
                    result.Append(c);
                }
                else
                {
                    result.Append('\\').Append(c);
                }
            }

            return result.ToString();
        }

        public static List<string> GetSearchTermsFromCpe(string cpe)
        {
            if(string.IsNullOrWhiteSpace(cpe))
            {
                return [];
            }

            var parts = (string[]) [];
            var vendorIndex = 1;
            var productIndex = 2;

            if (cpe.StartsWith("cpe:2.3:"))
            {
                parts = cpe.Split(':');
                vendorIndex = 3;
                productIndex = 4;
            }
            else if (cpe.StartsWith("cpe:/"))
            {
                parts = cpe.Substring(5).Split(':');
                vendorIndex = 1;
                productIndex = 2;
            }
            else
            {
                throw new ArgumentException("Unsupported CPE format.");
            }

            if (parts.Length <= productIndex)
            {
                return [];
            }

            var vendor = parts[vendorIndex];
            var product = parts[productIndex];

            return [.. new[] { vendor, product }
                .Where(s => !string.IsNullOrWhiteSpace(s) && s != "*" && s != "-")
                .Select(s => s.Replace("_", " "))
                .Distinct(StringComparer.OrdinalIgnoreCase)];
        }
    }
}
