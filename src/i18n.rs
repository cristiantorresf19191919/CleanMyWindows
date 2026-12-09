use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Es,
}
impl Language {
    pub fn from_windows_id(id: u16) -> Self {
        if id & 0x03ff == 0x0a {
            Self::Es
        } else {
            Self::En
        }
    }
    pub fn system() -> Self {
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            Self::from_windows_id(unsafe { GetUserDefaultUILanguage() })
        }
        #[cfg(not(windows))]
        {
            if std::env::var("LANG").unwrap_or_default().starts_with("es") {
                Self::Es
            } else {
                Self::En
            }
        }
    }
    pub fn load() -> Self {
        crate::vault::root()
            .ok()
            .and_then(|p| p.parent().map(|p| p.join("preferences.json")))
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Preferences>(&b).ok())
            .map(|p| p.language)
            .unwrap_or_else(Self::system)
    }
    pub fn save(self) -> Result<(), String> {
        let base = crate::vault::root()?;
        let p = base
            .parent()
            .ok_or("Preferences parent unavailable")?
            .join("preferences.json");
        crate::vault::save_json(&p, &Preferences { language: self })
    }
    pub fn detail(self, text: &str) -> String {
        if self == Self::En {
            return text.into();
        }
        match text {
            "Your account" => "Tu cuenta",
            "All users · 64-bit" => "Todos los usuarios · 64 bits",
            "All users · 32-bit" => "Todos los usuarios · 32 bits",
            "Cleanup" => "Limpieza",
            "ThreatReview" => "Revisión de amenazas",
            "StartupFile" => "Archivo de inicio",
            "Held" => "Retenido",
            "Pending" => "Pendiente",
            "Not moved" => "Sin mover",
            "Restored" => "Restaurado",
            "Removed" => "Eliminado",
            "Paused" => "Pausado",
            "Not paused" => "Sin pausar",
            "Encoded script command · inspect its purpose" => {
                "Comando de script codificado · revisa su propósito"
            }
            "Launches from a temporary location" => "Se inicia desde una ubicación temporal",
            "Script-based launcher · not automatically a threat" => {
                "Inicio mediante script · no implica una amenaza"
            }
            "Executable path contains unquoted spaces" => {
                "La ruta ejecutable contiene espacios sin comillas"
            }
            "Executable is missing or inaccessible" => "El ejecutable falta o no es accesible",
            _ => text,
        }
        .into()
    }
}
#[derive(Serialize, Deserialize)]
struct Preferences {
    language: Language,
}
#[macro_export]
macro_rules! tr {
    ($lang:expr,$en:literal,$es:literal) => {
        match $lang {
            $crate::i18n::Language::En => $en,
            $crate::i18n::Language::Es => $es,
        }
    };
}
#[macro_export]
macro_rules! trf {($lang:expr,$en:literal,$es:literal $(,$($args:tt)*)?)=>{match $lang{$crate::i18n::Language::En=>format!($en $(,$($args)*)?),$crate::i18n::Language::Es=>format!($es $(,$($args)*)?)}};}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spanish_regions_and_english_are_detected() {
        assert_eq!(Language::from_windows_id(0x240a), Language::Es);
        assert_eq!(Language::from_windows_id(0x0c0a), Language::Es);
        assert_eq!(Language::from_windows_id(0x0409), Language::En);
    }
    #[test]
    fn language_codes_roundtrip() {
        for lang in [Language::En, Language::Es] {
            let bytes = serde_json::to_vec(&Preferences { language: lang }).unwrap();
            let read: Preferences = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(read.language, lang);
        }
    }
    #[test]
    fn translated_formats_preserve_unicode_values() {
        let name = "café 🦀";
        let n = 3;
        assert_eq!(
            trf!(Language::Es, "{n} files: {name}", "{n} archivos: {name}"),
            "3 archivos: café 🦀"
        );
        assert_eq!(
            trf!(Language::Es, "{} files", "{} archivos", 7),
            "7 archivos"
        );
    }
}
