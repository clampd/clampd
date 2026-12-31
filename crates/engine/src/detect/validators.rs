//! Built-in validators for the `validator` matcher (doc 01 §6.2).

/// Payment card number: 13 to 19 digits (spaces and dashes ignored) with a valid Luhn checksum.
pub(super) fn luhn(s: &str) -> bool {
    if s.chars()
        .any(|c| !(c.is_ascii_digit() || c == ' ' || c == '-'))
    {
        return false;
    }
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// ISO 13616 registry: each country's IBAN length.
const IBAN_LENGTHS: [(&str, usize); 77] = [
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NL", 18),
    ("NO", 15),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("SA", 24),
    ("SC", 31),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
];

/// IBAN with a valid ISO 13616 mod-97 checksum and its country's registry
/// length (spaces ignored).
pub(super) fn iban(s: &str) -> bool {
    let compact: String = s
        .chars()
        .filter(|c| *c != ' ')
        .collect::<String>()
        .to_ascii_uppercase();
    let bytes = compact.as_bytes();
    if !(15..=34).contains(&bytes.len())
        || !bytes.iter().take(2).all(u8::is_ascii_uppercase)
        || !bytes.iter().skip(2).take(2).all(u8::is_ascii_digit)
        || !bytes.iter().all(u8::is_ascii_alphanumeric)
    {
        return false;
    }
    let country = compact.get(..2).unwrap_or_default();
    if !IBAN_LENGTHS
        .iter()
        .any(|(c, n)| *c == country && *n == bytes.len())
    {
        return false;
    }
    let rearranged = bytes.iter().skip(4).chain(bytes.iter().take(4));
    let mut rem: u32 = 0;
    for &b in rearranged {
        let v = if b.is_ascii_digit() {
            u32::from(b - b'0')
        } else {
            u32::from(b - b'A') + 10
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

/// Digits of `s`, in order.
fn digits(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

/// A number written to look made up (doc 23 §18): a run of 5 zeros, one
/// digit 6 times in a row, or a 6-digit counting run up or down. Test
/// data is full of these; issued numbers rarely are.
pub(super) fn made_up(s: &str) -> bool {
    let d = digits(s);
    let runs = |len: usize, ok: &dyn Fn(u8, u8) -> bool| {
        d.windows(len)
            .any(|w| w.windows(2).all(|p| matches!(p, [a, b] if ok(*a, *b))))
    };
    d.windows(5).any(|w| w.iter().all(|x| *x == 0))
        || runs(6, &|a, b| a == b)
        || runs(6, &|a, b| b == (a + 1) % 10)
        || runs(6, &|a, b| a == (b + 1) % 10)
}

/// Payment card number: Luhn, an issuer prefix with its length, and not
/// made up. Spaces and dashes are ignored.
pub(super) fn card(s: &str) -> bool {
    if !luhn(s) || made_up(s) {
        return false;
    }
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    let n = d.len();
    let p = |k: usize| d.get(..k).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let (p2, p3, p4, p6) = (p(2), p(3), p(4), p(6));
    if d.starts_with('4') {
        return matches!(n, 13 | 16 | 19);
    }
    if (51..=55).contains(&p2) || (2221..=2720).contains(&p4) {
        return n == 16;
    }
    if p2 == 34 || p2 == 37 {
        return n == 15;
    }
    if p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) || (622_126..=622_925).contains(&p6) {
        return (16..=19).contains(&n);
    }
    if (3528..=3589).contains(&p4) || p2 == 62 {
        return (16..=19).contains(&n);
    }
    if p2 == 36 || (300..=305).contains(&p3) || p2 == 38 {
        return (14..=19).contains(&n);
    }
    if matches!(p2, 50 | 56 | 57 | 58 | 60 | 63 | 67) {
        return (16..=19).contains(&n);
    }
    false
}

/// Estonian personal code: century and sex, a real birth date, and the
/// two-pass mod-11 check digit.
pub(super) fn isikukood(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 11 || s.len() != 11 || made_up(s) {
        return false;
    }
    let (Some(&first), Some(&check)) = (d.first(), d.last()) else {
        return false;
    };
    let century = match first {
        1 | 2 => 1800,
        3 | 4 => 1900,
        5 | 6 => 2000,
        _ => return false,
    };
    let num = |i: usize, j: usize| {
        u32::from(d.get(i).copied().unwrap_or(0)) * 10 + u32::from(d.get(j).copied().unwrap_or(0))
    };
    let (year, month, day) = (century + num(1, 2), num(3, 4), num(5, 6));
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > days {
        return false;
    }
    let sum = |w: [u32; 10]| -> u32 {
        d.iter()
            .take(10)
            .zip(w)
            .map(|(x, w)| u32::from(*x) * w)
            .sum::<u32>()
            % 11
    };
    let mut m = sum([1, 2, 3, 4, 5, 6, 7, 8, 9, 1]);
    if m == 10 {
        m = sum([3, 4, 5, 6, 7, 8, 9, 1, 2, 3]);
        if m == 10 {
            m = 0;
        }
    }
    m == u32::from(check)
}

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// India's Aadhaar number: 12 digits, the first 2 to 9, a Verhoeff check
/// digit; not UIDAI's sandbox range (`9999…`) or made up.
pub(super) fn aadhaar(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 12
        || d.first().is_none_or(|f| *f < 2)
        || made_up(s)
        || d.starts_with(&[9, 9, 9, 9])
    {
        return false;
    }
    let mut c = 0u8;
    for (i, x) in d.iter().rev().enumerate() {
        let p = VERHOEFF_P
            .get(i % 8)
            .and_then(|row| row.get(usize::from(*x)))
            .copied()
            .unwrap_or(0);
        c = VERHOEFF_D
            .get(usize::from(c))
            .and_then(|row| row.get(usize::from(p)))
            .copied()
            .unwrap_or(1);
    }
    c == 0
}

/// India's PAN: 5 letters, 4 digits, a letter; the 4th letter a holder
/// type. Its check letter's algorithm is not published, so it is not
/// checked.
pub(super) fn pan(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().take(5).all(u8::is_ascii_uppercase)
        && b.iter().skip(5).take(4).all(u8::is_ascii_digit)
        && b.last().is_some_and(u8::is_ascii_uppercase)
        && b.get(3).is_some_and(|t| b"PCHFATBLJG".contains(t))
}

/// India's GST number: a state code, a PAN, an entity digit, `Z`, and a
/// mod-36 check character.
pub(super) fn gstin(s: &str) -> bool {
    const B36: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let b = s.as_bytes();
    let state = s.get(..2).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    if b.len() != 15
        || !(1..=38).contains(&state)
        || !s.get(2..12).is_some_and(pan)
        || b.get(13) != Some(&b'Z')
    {
        return false;
    }
    let mut total = 0usize;
    for (i, c) in b.iter().take(14).enumerate() {
        let Some(v) = B36.iter().position(|x| x == c) else {
            return false;
        };
        let p = v * if i % 2 == 1 { 2 } else { 1 };
        total += p / 36 + p % 36;
    }
    B36.get((36 - total % 36) % 36) == b.get(14)
}

/// UK National Insurance number: two prefix letters HMRC issues, 6 digits
/// (spaces allowed), a suffix A to D; not made up.
pub(super) fn nino(s: &str) -> bool {
    let c: String = s
        .chars()
        .filter(|c| *c != ' ')
        .collect::<String>()
        .to_ascii_uppercase();
    let b = c.as_bytes();
    let first_ok = |x: u8| b"ABCEGHJKLMNOPRSTWXYZ".contains(&x);
    let second_ok = |x: u8| b"ABCEGHJKLMNPRSTWXYZ".contains(&x);
    b.len() == 9
        && b.first().is_some_and(|x| first_ok(*x))
        && b.get(1).is_some_and(|x| second_ok(*x))
        && b.iter().skip(2).take(6).all(u8::is_ascii_digit)
        && b.get(8).is_some_and(|x| (b'A'..=b'D').contains(x))
        && !["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"].contains(&c.get(..2).unwrap_or_default())
        && !made_up(&c)
}

/// US Social Security number `ddd-dd-dddd`: an area not 000, 666 or
/// 9xx, a group not 00, a serial not 0000; not made up. There is no check
/// digit.
pub(super) fn ssn(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some(a), Some(g), Some(n), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.len() == 3
        && g.len() == 2
        && n.len() == 4
        && s.bytes().filter(u8::is_ascii_digit).count() == 9
        && a != "000"
        && a != "666"
        && !a.starts_with('9')
        && g != "00"
        && n != "0000"
        && !made_up(s)
}

/// The form a test list holds for a validator's match (doc 23 §18): the
/// kind, `:`, and the value without spaces or dashes, upper case. `None`
/// for a validator that has no list form.
pub(crate) fn list_form(kind: &str, s: &str) -> Option<String> {
    PII_KINDS.contains(&kind).then(|| {
        let v: String = s
            .chars()
            .filter(|c| *c != ' ' && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        format!("{kind}:{v}")
    })
}

/// Validators whose matches a test list can hold (`[[name_list]]`
/// entries `card:4242…`).
pub(crate) const PII_KINDS: [&str; 8] = [
    "card",
    "iban",
    "gstin",
    "isikukood",
    "aadhaar",
    "pan",
    "nino",
    "ssn",
];

/// AWS access key id: a known 4-letter prefix and 16 base32 characters.
pub(super) fn aws_access_key_id(s: &str) -> bool {
    const PREFIXES: [&str; 8] = [
        "AKIA", "ASIA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "AGPA",
    ];
    s.len() == 20
        && PREFIXES.iter().any(|p| s.starts_with(p))
        && s.bytes()
            .skip(4)
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}
