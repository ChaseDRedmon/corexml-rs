using System.Buffers;
using System.Text;
using CoreXml;
using CoreXml.Cryptography;
using CoreXml.Dom;
using CoreXml.Geospatial.Gpx;
using CoreXml.Iso20022;
using CoreXml.Json;
using CoreXml.Media.TimedText;
using CoreXml.RelaxNg;
using CoreXml.Schema;
using CoreXml.Schematron;
using CoreXml.Svg.Sanitizer;
using CoreXml.Xbrl;
using CoreXml.XPath;
using CoreXml.XPath2;

if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: CoreXmlDiffOracle <corpus.tsv>");
    return 2;
}

string corpusPath = args[0];
foreach (string rawLine in File.ReadLines(corpusPath, Encoding.UTF8))
{
    if (string.IsNullOrWhiteSpace(rawLine) || rawLine.StartsWith('#'))
        continue;

    string[] parts = rawLine.Split('\t');
    if (parts.Length < 4)
    {
        Console.Error.WriteLine($"Malformed corpus line: {rawLine}");
        return 2;
    }

    string id = parts[0];
    string kind = parts[1];
    byte[] argBytes = parts[2].Length == 0 ? [] : Convert.FromBase64String(parts[2]);
    byte[] inputBytes = parts[3].Length == 0 ? [] : Convert.FromBase64String(parts[3]);

    (bool ok, byte[] payload) = EvaluateCase(kind, argBytes, inputBytes);
    string status = ok ? "OK" : "ERR";
    string payloadB64 = payload.Length == 0 ? string.Empty : Convert.ToBase64String(payload);
    Console.WriteLine($"{id}\t{status}\t{payloadB64}");
}

return 0;

static (bool Ok, byte[] Payload) EvaluateCase(string kind, byte[] argBytes, byte[] inputBytes)
{
    try
    {
        switch (kind)
        {
            case "xml_dom":
            {
                using XmlDocument doc = XmlDocument.Parse(inputBytes);
                return (true, []);
            }
            case "exc_c14n":
            {
                string prefixSpec = Encoding.UTF8.GetString(argBytes).Trim();
                string[] prefixes = prefixSpec.Length == 0
                    ? []
                    : prefixSpec.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var opts = new XmlCanonicalizationOptions
                {
                    Algorithm = XmlCanonicalizationAlgorithm.ExclusiveC14n10WithoutComments,
                    InclusiveNamespacePrefixes = prefixes,
                };
                byte[] canonical = Utf8Canonicalizer.CanonicalizeToUtf8Bytes(inputBytes, opts);
                return (true, canonical);
            }
            case "c14n11":
            {
                var opts = new XmlCanonicalizationOptions
                {
                    Algorithm = XmlCanonicalizationAlgorithm.InclusiveC14n11WithoutComments,
                };
                byte[] canonical = Utf8Canonicalizer.CanonicalizeToUtf8Bytes(inputBytes, opts);
                return (true, canonical);
            }
            case "xpath1":
            {
                string exprText = Encoding.UTF8.GetString(argBytes);
                using XmlDocument doc = XmlDocument.Parse(inputBytes);
                var ns = new XmlNamespaceContext();
                ns.AddNamespace("p", "urn:p");
                ns.AddNamespace("d", "urn:d");
                XmlXPathExpression expr = XmlXPathExpression.Compile(exprText, ns);
                string result = expr.EvaluateString(doc);
                return (true, Encoding.UTF8.GetBytes(result));
            }
            case "xpath2":
            {
                string exprText = Encoding.UTF8.GetString(argBytes);
                using XmlDocument doc = XmlDocument.Parse(inputBytes);
                var ns = new XmlNamespaceContext();
                ns.AddNamespace("p", "urn:p");
                ns.AddNamespace("d", "urn:d");
                XmlXPath2Expression expr = XmlXPath2Expression.Compile(exprText, ns);
                string result = expr.EvaluateString(doc);
                return (true, Encoding.UTF8.GetBytes(result));
            }
            case "xsd":
            {
                XmlCompiledSchema schema = XmlCompiledSchema.Compile(argBytes);
                XmlSchemaValidationResult res = schema.Validate(inputBytes);
                return (res.IsValid, []);
            }
            case "schematron":
            {
                SchematronSchema schema = SchematronSchema.Compile(argBytes);
                SchematronReport report = schema.Validate(inputBytes);
                return (report.IsValid, []);
            }
            case "relaxng":
            {
                RelaxNgSchema schema = RelaxNgSchema.Compile(argBytes, RelaxNgSyntax.Auto);
                RelaxNgValidationResult res = schema.Validate(inputBytes);
                return (res.IsValid, []);
            }
            case "xml_to_json":
            {
                var transcoder = new XmlJsonTranscoder();
                var buffer = new ArrayBufferWriter<byte>();
                transcoder.XmlToJson(inputBytes, buffer);
                return (buffer.WrittenCount > 0, []);
            }
            case "svg_sanitize":
            {
                var sanitizer = new SvgSanitizer();
                byte[] clean = sanitizer.Sanitize(inputBytes, out _);
                string text = Encoding.UTF8.GetString(clean);
                string lower = text.ToLowerInvariant();
                bool safe = !lower.Contains("<script") && !lower.Contains("javascript:") && !lower.Contains("onload=");
                return (safe, safe ? Encoding.UTF8.GetBytes("safe") : []);
            }
            case "iso20022":
            {
                Iso20022EnvelopeValidationResult res = Iso20022EnvelopeReader.ValidateEnvelope(inputBytes);
                return (res.IsValid, []);
            }
            case "gpx":
            {
                _ = GpxReader.Read(inputBytes);
                return (true, []);
            }
            case "ttml":
            {
                _ = TtmlDocument.Parse(inputBytes);
                return (true, []);
            }
            case "xbrl":
            {
                _ = XbrlInstanceReader.Parse(inputBytes);
                return (true, []);
            }
            case "ixbrl":
            {
                _ = InlineXbrlExtractor.Extract(inputBytes, requireLanguageOnNonNumeric: true);
                return (true, []);
            }
            default:
                throw new InvalidOperationException($"Unknown differential oracle case kind: {kind}");
        }
    }
    catch
    {
        return (false, []);
    }
}
