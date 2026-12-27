use std::collections::HashMap;

pub(crate) fn base_score(vector: &str) -> Option<f64> {
    let metrics = vector
        .strip_prefix("CVSS:3.1/")
        .or_else(|| vector.strip_prefix("CVSS:3.0/"))?;
    let mut values = HashMap::new();
    for metric in metrics.split('/') {
        let (name, value) = metric.split_once(':')?;
        if values.insert(name, value).is_some() {
            return None;
        }
    }
    let of = |name: &str, scale: &[(&str, f64)]| {
        let value = values.get(name)?;
        scale
            .iter()
            .find(|(known, _)| known == value)
            .map(|(_, weight)| *weight)
    };
    let changes_scope = of("S", &[("U", 0.0), ("C", 1.0)])? > 0.0;
    let privileges: &[_] = if changes_scope {
        &[("N", 0.85), ("L", 0.68), ("H", 0.5)]
    } else {
        &[("N", 0.85), ("L", 0.62), ("H", 0.27)]
    };
    let ease = 8.22
        * of("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?
        * of("AC", &[("L", 0.77), ("H", 0.44)])?
        * of("PR", privileges)?
        * of("UI", &[("N", 0.85), ("R", 0.62)])?;
    let mut kept = 1.0;
    for name in ["C", "I", "A"] {
        kept *= 1.0 - of(name, &[("H", 0.56), ("L", 0.22), ("N", 0.0)])?;
    }
    let loss: f64 = 1.0 - kept;
    let impact = if changes_scope {
        7.52 * (loss - 0.029) - 3.25 * (loss - 0.02).powi(15)
    } else {
        6.42 * loss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let factor = if changes_scope { 1.08 } else { 1.0 };
    let score = (factor * (impact + ease)).min(10.0);
    let scaled = (score * 100_000.0).round();
    Some((scaled / 10_000.0).ceil() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_match_the_published_examples() {
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Some(9.8)),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", Some(10.0)),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Some(6.1)),
            ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", Some(6.4)),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", Some(7.5)),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", Some(0.0)),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", None),
            ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H", None),
            ("high", None),
        ] {
            assert_eq!(base_score(vector), score, "{vector}");
        }
    }
}
