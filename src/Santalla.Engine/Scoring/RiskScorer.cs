using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;

namespace Santalla.Engine.Scoring;

/// <summary>
/// Combina hallazgos en una puntuación 0..100 y un veredicto.
///
/// 1. Lista blanca → Seguro.
/// 2. Hallazgos heurísticos: se suman y se recortan a <see cref="ScoringPolicy.HeuristicCap"/>.
/// 3. Resto de hallazgos positivos (y el bloque heurístico) se combinan como probabilidades
///    independientes: score = 100·(1 − Π(1 − wᵢ·cᵢ/100)). Dos indicios medios refuerzan sin sumar linealmente.
/// 4. Señales de confianza (firma digital válida, reputación limpia) restan, pero nunca frente a
///    una detección fuerte (≥ umbral de malicioso).
/// 5. Sin indicios: Seguro solo si el análisis fue completo y, para ejecutables, hay evidencia
///    positiva; en otro caso Desconocido.
/// </summary>
public sealed class RiskScorer(ScoringPolicy policy) : IRiskScorer
{
    public static readonly string[] ExecutableExtensions =
    [
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".msi", ".ps1", ".psm1", ".bat", ".cmd",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".sct",
    ];

    public Assessment Score(ScanTarget target, IReadOnlyList<Finding> findings, ReputationReport? reputation)
    {
        var explanation = new List<string>();
        if (findings.Any(f => f.Category == FindingCategory.Whitelist))
            return new Assessment { Verdict = Verdict.Safe, Score = 0, Findings = findings, Explanation = ["Hash en la lista blanca"] };

        var adjusted = findings.Select(Adjust).ToList();
        var positives = adjusted.Where(f => f.Weight > 0).ToList();
        var heuristic = positives.Where(f => f.Category is FindingCategory.Heuristic or FindingCategory.Behavior).ToList();
        var others = positives.Except(heuristic).ToList();

        var contributions = others.Select(f => f.Weight * f.Confidence).ToList();
        if (heuristic.Count > 0)
        {
            var sum = heuristic.Sum(f => f.Weight * f.Confidence);
            var capped = Math.Min(sum, policy.HeuristicCap);
            contributions.Add(capped);
            explanation.Add($"Heurística: {heuristic.Count} indicios, {sum:F0} puntos (máx. {policy.HeuristicCap})");
        }

        var combined = 100 * (1 - contributions.Aggregate(1.0, (acc, c) => acc * (1 - Math.Clamp(c, 0, 100) / 100.0)));
        // Las listas masivas de hashes (VirusShare…) no impiden que una firma digital válida rebaje el veredicto:
        // un binario firmado por Microsoft/catálogo con coincidencia solo en esas listas queda como sospechoso.
        var gating = others.Where(f => !f.RuleId.StartsWith("hashset:", StringComparison.Ordinal)).ToList();
        var strongest = gating.Count == 0 ? 0 : gating.Max(f => f.Weight * f.Confidence);
        foreach (var f in others.OrderByDescending(f => f.Weight * f.Confidence))
            explanation.Add($"{f.Engine}: {f.ThreatName ?? f.RuleId} ({f.Weight * f.Confidence:F0})");

        var trust = adjusted.Where(f => f.Weight < 0).ToList();
        if (trust.Count > 0 && strongest < policy.MaliciousThreshold)
        {
            var bonus = trust.Sum(f => f.Weight * f.Confidence);
            combined += bonus;
            explanation.AddRange(trust.Select(f => $"Confianza: {f.Description} {f.Evidence} ({f.Weight * f.Confidence:F0})"));
        }

        // Firma válida + una sola fuente fuerte: no basta para Malicioso (p. ej. ClamAV "Expiro" sobre un binario
        // firmado de WPS Office). Un virus infector rompería la firma, así que se exige corroboración.
        var strongSources = gating.Where(f => f.Weight * f.Confidence >= policy.MaliciousThreshold).Select(f => f.Engine)
            .Concat(others.Where(f => f.RuleId.StartsWith("hashset:", StringComparison.Ordinal)).Select(f => f.Engine))
            .Distinct().Count();
        var signed = trust.Any(f => f.Category == FindingCategory.DigitalSignature);
        if (policy.RequireCorroborationForSigned && signed && strongSources == 1 && combined >= policy.MaliciousThreshold
            && !findings.Any(f => f.Category == FindingCategory.Blacklist))
        {
            combined = policy.MaliciousThreshold - 1;
            explanation.Add("Firma digital válida y una sola fuente de detección: Sospechoso hasta que otra fuente lo confirme (posible falso positivo)");
        }

        var score = (int)Math.Round(Math.Clamp(combined, 0, 100));
        var threat = positives.OrderByDescending(f => f.Weight * f.Confidence).FirstOrDefault(f => f.ThreatName is not null)?.ThreatName;

        Verdict verdict;
        if (score >= policy.MaliciousThreshold) verdict = Verdict.Malicious;
        else if (score >= policy.SuspiciousThreshold) verdict = Verdict.Suspicious;
        else
        {
            var incomplete = findings.Any(f => f.RuleId == "analysis.incomplete");
            var executable = ExecutableExtensions.Contains(target.Extension) || findings.Any(f => f.Engine == "Heuristic.PE");
            var hasTrust = trust.Count > 0;
            if (incomplete && !hasTrust)
            {
                verdict = Verdict.Unknown;
                explanation.Add("Análisis incompleto: " + string.Join("; ", findings.Where(f => f.RuleId == "analysis.incomplete").Select(f => f.Evidence)));
            }
            else if (executable && policy.RequireTrustEvidenceForExecutables && !hasTrust)
            {
                verdict = Verdict.Unknown;
                explanation.Add("Ejecutable sin indicios pero sin evidencia de legitimidad (firma, reputación o lista blanca)");
            }
            else
            {
                verdict = Verdict.Safe;
                if (explanation.Count == 0) explanation.Add("Sin indicadores relevantes conocidos");
            }
            threat = null;
        }

        var families = positives.Select(Family).Distinct().OrderBy(f => f).ToList();
        if (verdict >= Verdict.Suspicious && families.Count > 0)
            explanation.Add($"Evidencias independientes: {families.Count} ({string.Join(", ", families)})");
        var severity = SeverityOf(verdict, threat, positives);
        return new Assessment
        {
            Verdict = verdict, Score = score, ThreatName = threat, Findings = adjusted, Explanation = explanation,
            Severity = severity, RecommendedAction = Recommend(verdict, target), EvidenceFamilies = families,
        };
    }

    /// <summary>Familia de evidencia: dos hallazgos de la misma familia no se corroboran entre sí.</summary>
    public static string Family(Finding f) => f.Category switch
    {
        FindingCategory.HashSignature or FindingCategory.Blacklist => "hash",
        _ when f.RuleId.StartsWith("hashset:", StringComparison.Ordinal) => "hash",
        FindingCategory.ClamAv => "firma de contenido",
        FindingCategory.Yara => "regla YARA",
        FindingCategory.Heuristic or FindingCategory.Behavior => "heurística",
        FindingCategory.Reputation => "reputación",
        FindingCategory.ArchiveMember => "contenido de archivo comprimido",
        _ => f.Category.ToString(),
    };

    private static readonly string[] CriticalMarkers = ["ransom", "lsass", "cred.", "stealer", "mimikatz", "cobaltstrike", "shellcode", "webshell"];

    private static Severity SeverityOf(Verdict verdict, string? threat, IReadOnlyList<Finding> positives)
    {
        if (verdict < Verdict.Suspicious) return positives.Count > 0 ? Severity.Low : Severity.None;
        var critical = positives.Any(f => CriticalMarkers.Any(m =>
            (f.ThreatName ?? "").Contains(m, StringComparison.OrdinalIgnoreCase) || f.RuleId.Contains(m, StringComparison.OrdinalIgnoreCase)))
            || (threat ?? "").Contains("ransom", StringComparison.OrdinalIgnoreCase);
        return verdict == Verdict.Malicious ? (critical ? Severity.Critical : Severity.High) : (critical ? Severity.High : Severity.Medium);
    }

    private static string Recommend(Verdict verdict, ScanTarget target) => verdict switch
    {
        Verdict.Malicious => "Poner en cuarentena. No abrir ni ejecutar. Si se ejecutó, desconecte el equipo de la red y revise las alertas de procesos.",
        Verdict.Suspicious => "No ejecutar ni abrir hasta revisarlo. Compruebe su origen; si es legítimo, márquelo como falso positivo.",
        Verdict.Unknown when ExecutableExtensions.Contains(target.Extension) => "Sin evidencias en ningún sentido: ejecútelo solo si conoce y confía en su origen.",
        Verdict.Unknown => "Análisis incompleto: vuelva a analizarlo más tarde.",
        _ => "Ninguna.",
    };

    /// <summary>Aplica la política a los pesos que dependen de configuración.</summary>
    private Finding Adjust(Finding f) => f.Category switch
    {
        FindingCategory.ClamAv => f with
        {
            Weight = f.RuleId.StartsWith("clamav:PUA.", StringComparison.OrdinalIgnoreCase) ? policy.ClamAvPuaWeight
                : f.RuleId.EndsWith(".UNOFFICIAL", StringComparison.OrdinalIgnoreCase) ? policy.ClamAvUnofficialWeight
                : policy.ClamAvWeight,
        },
        FindingCategory.DigitalSignature when f.Weight < 0 => f with { Weight = policy.TrustedSignatureBonus },
        _ => f,
    };
}
