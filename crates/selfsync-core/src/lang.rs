//! Язык сообщений для человека: английский (по умолчанию) или русский.
//!
//! Обе версии текста стоят рядом в месте использования — [`tr!`](crate::tr) для
//! сообщений с подстановками, [`trs!`](crate::trs) для готовых строк. Коды ошибок,
//! поля JSON и метрики от языка не зависят. Язык один на процесс: его ставит `main`
//! сервера и CLI ([`init`]) или плагин (`setLanguage` в WASM).

use std::sync::atomic::{AtomicBool, Ordering};

static RUSSIAN: AtomicBool = AtomicBool::new(false);

/// Сообщения по-русски?
pub fn russian() -> bool {
    RUSSIAN.load(Ordering::Relaxed)
}

/// Язык по коду или локали: `ru`, `ru-RU`, `ru_RU.UTF-8` — русский, остальное —
/// английский.
pub fn set(code: &str) {
    RUSSIAN.store(is_russian(code), Ordering::Relaxed);
}

/// Язык процесса: `SELFSYNC_LANG`, иначе локаль, как её выбирает gettext
/// (`LC_ALL`, `LC_MESSAGES`, `LANG` — первая непустая).
pub fn init() {
    set(&pick(|name| std::env::var(name).ok()));
}

fn pick(env: impl Fn(&str) -> Option<String>) -> String {
    ["SELFSYNC_LANG", "LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(env)
        .find(|v| !v.trim().is_empty())
        .unwrap_or_default()
}

fn is_russian(code: &str) -> bool {
    code.trim()
        .split(['-', '_', '.', '@'])
        .next()
        .is_some_and(|l| l.eq_ignore_ascii_case("ru"))
}

/// `format!` на языке процесса: `tr!("english {x}", "по-русски {x}", args…)`.
/// Аргументы общие для обеих строк.
#[macro_export]
macro_rules! tr {
    ($en:literal, $ru:literal $(, $($arg:tt)*)?) => {
        if $crate::lang::russian() {
            ::std::format!($ru $(, $($arg)*)?)
        } else {
            ::std::format!($en $(, $($arg)*)?)
        }
    };
}

/// Готовая строка (`&'static str`) на языке процесса.
#[macro_export]
macro_rules! trs {
    ($en:literal, $ru:literal $(,)?) => {
        if $crate::lang::russian() { $ru } else { $en }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_codes() {
        for c in ["ru", "RU", "ru-RU", "ru_RU.UTF-8", "ru@x", " ru "] {
            assert!(is_russian(c), "{c}");
        }
        for c in ["", "C", "C.UTF-8", "en_US.UTF-8", "rue", "uk_UA", "de"] {
            assert!(!is_russian(c), "{c}");
        }
    }

    #[test]
    fn first_non_empty_variable_wins() {
        let env = |vars: &'static [(&str, &str)]| {
            pick(move |n| {
                vars.iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| (*v).to_owned())
            })
        };
        assert_eq!(env(&[("LANG", "ru_RU.UTF-8")]), "ru_RU.UTF-8");
        assert_eq!(env(&[("LANG", "ru_RU.UTF-8"), ("LC_ALL", "C")]), "C");
        assert_eq!(
            env(&[("LANG", "ru_RU.UTF-8"), ("LC_ALL", "")]),
            "ru_RU.UTF-8"
        );
        assert_eq!(env(&[("LC_ALL", "ru"), ("SELFSYNC_LANG", "en")]), "en");
        assert_eq!(env(&[]), "");
    }
}
