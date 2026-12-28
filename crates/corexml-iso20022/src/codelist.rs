//! Immutable, offline ISO 4217 currency minor-unit and ISO 20022 external code list snapshot.

use std::collections::{HashMap, HashSet};

use crate::error::{Iso20022Error, Iso20022ErrorCode};

/// External purpose code list name (`ExternalPurpose1Code`).
pub const EXTERNAL_PURPOSE_1_CODE: &str = "ExternalPurpose1Code";

/// External category purpose code list name (`ExternalCategoryPurpose1Code`).
pub const EXTERNAL_CATEGORY_PURPOSE_1_CODE: &str = "ExternalCategoryPurpose1Code";

/// External charge type code list name (`ExternalChargeType1Code`).
pub const EXTERNAL_CHARGE_TYPE_1_CODE: &str = "ExternalChargeType1Code";

/// External return reason code list name (`ExternalReturnReason1Code`).
pub const EXTERNAL_RETURN_REASON_1_CODE: &str = "ExternalReturnReason1Code";

/// External clearing system identification code list name (`ExternalClearingSystemIdentification1Code`).
pub const EXTERNAL_CLEARING_SYSTEM_ID_1_CODE: &str = "ExternalClearingSystemIdentification1Code";

/// Immutable ISO 4217 currency entry describing the active minor-unit decimal scale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022CurrencyInfo {
    /// Three-letter uppercase ISO 4217 currency code.
    pub code: String,
    /// Number of permitted minor-unit fractional digits (`0..=6`).
    pub minor_unit_digits: u8,
}

/// Offline-only immutable snapshot provider for ISO 4217 currencies and ISO 20022 external code
/// lists. Performs zero network or filesystem I/O.
#[derive(Debug, Clone)]
pub struct Iso20022CodeListProvider {
    version: String,
    effective_date: String,
    currencies: HashMap<String, Iso20022CurrencyInfo>,
    external_lists: HashMap<String, HashSet<String>>,
}

impl Default for Iso20022CodeListProvider {
    fn default() -> Self {
        Self::built_in_default()
    }
}

impl Iso20022CodeListProvider {
    /// Returns the built-in offline default snapshot with synthetic ISO 4217 and external codes.
    #[must_use]
    pub fn built_in_default() -> Self {
        let mut builder = Iso20022CodeListBuilder::new("2025-Q1-synthetic", "2025-01-01");

        for code in [
            "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "SEK", "NOK", "DKK", "PLN", "CZK",
            "HUF", "RON", "BGN", "TRY", "ZAR", "BRL", "MXN", "ARS", "COP", "PEN", "CNY", "HKD",
            "SGD", "TWD", "INR", "IDR", "MYR", "PHP", "THB", "AED", "SAR", "QAR", "ILS", "EGP",
            "NGN", "KES", "MAD", "UAH",
        ] {
            let _ = builder.set_currency(code, 2);
        }

        for code in [
            "JPY", "KRW", "CLP", "ISK", "VND", "XAF", "XOF", "XPF", "PYG", "UGX", "RWF", "GNF",
            "BIF", "DJF", "KMF", "VUV",
        ] {
            let _ = builder.set_currency(code, 0);
        }

        for code in ["KWD", "BHD", "OMR", "TND", "JOD", "IQD", "LYD"] {
            let _ = builder.set_currency(code, 3);
        }

        let _ = builder.set_currency("CLF", 4);
        let _ = builder.set_currency("UYW", 4);

        let _ = builder.set_external_code_list(
            EXTERNAL_PURPOSE_1_CODE,
            [
                "BKDF", "BONU", "CASH", "CBFF", "CBTV", "COLL", "COMM", "CORT", "DIVD", "FCPM",
                "GDDS", "GOVT", "INTC", "LOAN", "MTUP", "OTHR", "PENS", "RENT", "SALA", "SECU",
                "SERV", "SUPP", "TAXS", "TRAD", "TREA", "UTIL",
            ],
        );

        let _ = builder.set_external_code_list(
            EXTERNAL_CATEGORY_PURPOSE_1_CODE,
            [
                "CASH", "CORT", "DIVI", "GOVT", "HEDG", "INTC", "INTE", "LOAN", "OTHR", "PENS",
                "SALA", "SECU", "SSBE", "SUPP", "TAXS", "TRAD", "TREA", "VATX", "WHLD",
            ],
        );

        let _ = builder.set_external_code_list(
            EXTERNAL_CHARGE_TYPE_1_CODE,
            ["BRKF", "COMM", "SUMO", "TELE"],
        );

        let _ = builder.set_external_code_list(
            EXTERNAL_RETURN_REASON_1_CODE,
            [
                "AC01", "AC04", "AC06", "AC13", "AG01", "AG02", "AM04", "AM05", "BE01", "BE04",
                "BE05", "CNOR", "CUST", "DNOR", "DUPL", "FF01", "FOCR", "MD01", "MD02", "MD06",
                "MD07", "MS02", "MS03", "RC01", "RR01", "RR02", "RR03", "RR04", "SL01", "TECH",
                "TM01",
            ],
        );

        let _ = builder.set_external_code_list(
            EXTERNAL_CLEARING_SYSTEM_ID_1_CODE,
            [
                "ATBLZ", "AUADB", "AUBSB", "CACPA", "CHBCC", "CHSIC", "CNAPS", "DEBLZ", "ESNCC",
                "GBDSC", "GBDSD", "GRBIC", "HKHIC", "IFSC", "ITNCC", "JPZGN", "KRKFC", "NZNCC",
                "PLKNR", "PTNCC", "RUCMG", "SGIBG", "TGT", "USABA", "USPID", "ZANCC",
            ],
        );

        builder.build()
    }

    /// Returns the snapshot version identifier.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the snapshot effective date string (`YYYY-MM-DD`).
    #[must_use]
    pub fn effective_date(&self) -> &str {
        &self.effective_date
    }

    /// Looks up ISO 4217 currency metadata for a three-letter uppercase code.
    #[must_use]
    pub fn get_currency(&self, code: &str) -> Option<&Iso20022CurrencyInfo> {
        if code.len() != 3 {
            return None;
        }
        self.currencies.get(code)
    }

    /// Looks up the minor-unit fractional digit count for a currency code.
    #[must_use]
    pub fn currency_minor_unit_digits(&self, code: &str) -> Option<u8> {
        self.get_currency(code).map(|info| info.minor_unit_digits)
    }

    /// Returns `true` when `code` exists in the named external code list snapshot.
    #[must_use]
    pub fn is_valid_external_code(&self, list_name: &str, code: &str) -> bool {
        if list_name.is_empty() || code.is_empty() {
            return false;
        }
        self.external_lists
            .get(list_name)
            .is_some_and(|set| set.contains(code))
    }

    /// Returns the codes configured for `list_name`, if present.
    #[must_use]
    pub fn external_codes(&self, list_name: &str) -> Option<&HashSet<String>> {
        self.external_lists.get(list_name)
    }

    /// Returns a mutable builder initialized with a copy of this snapshot.
    #[must_use]
    pub fn to_builder(&self) -> Iso20022CodeListBuilder {
        Iso20022CodeListBuilder {
            version: self.version.clone(),
            effective_date: self.effective_date.clone(),
            currencies: self.currencies.clone(),
            external_lists: self.external_lists.clone(),
        }
    }
}

/// Builder for constructing immutable offline [`Iso20022CodeListProvider`] snapshots.
#[derive(Debug, Clone)]
pub struct Iso20022CodeListBuilder {
    version: String,
    effective_date: String,
    currencies: HashMap<String, Iso20022CurrencyInfo>,
    external_lists: HashMap<String, HashSet<String>>,
}

impl Iso20022CodeListBuilder {
    /// Creates an empty builder with the given version and effective date (`YYYY-MM-DD`).
    #[must_use]
    pub fn new(version: impl Into<String>, effective_date: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            effective_date: effective_date.into(),
            currencies: HashMap::new(),
            external_lists: HashMap::new(),
        }
    }

    /// Adds or overrides an ISO 4217 currency entry (3 uppercase ASCII letters, `0..=6` digits).
    pub fn set_currency(&mut self, code: &str, minor_unit_digits: u8) -> Result<(), Iso20022Error> {
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::UnknownCurrencyCode,
                "Currency code must be exactly 3 uppercase ASCII letters.",
            ));
        }
        if minor_unit_digits > 6 {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::DecimalPrecisionExceeded,
                "Currency minor unit digits must be between 0 and 6.",
            ));
        }
        self.currencies.insert(
            code.to_owned(),
            Iso20022CurrencyInfo {
                code: code.to_owned(),
                minor_unit_digits,
            },
        );
        Ok(())
    }

    /// Removes a currency code from the builder.
    pub fn remove_currency(&mut self, code: &str) {
        self.currencies.remove(code);
    }

    /// Adds a single code to an external code list.
    pub fn add_external_code(&mut self, list_name: &str, code: &str) -> Result<(), Iso20022Error> {
        if list_name.trim().is_empty() || code.trim().is_empty() {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::UnknownExternalCode,
                "External code list name and code must be non-empty.",
            ));
        }
        self.external_lists
            .entry(list_name.to_owned())
            .or_default()
            .insert(code.to_owned());
        Ok(())
    }

    /// Replaces the contents of an external code list.
    pub fn set_external_code_list<'a, I>(
        &mut self,
        list_name: &str,
        codes: I,
    ) -> Result<(), Iso20022Error>
    where
        I: IntoIterator<Item = &'a str>,
    {
        if list_name.trim().is_empty() {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::UnknownExternalCode,
                "External code list name must be non-empty.",
            ));
        }
        let mut set = HashSet::new();
        for code in codes {
            if code.trim().is_empty() {
                return Err(Iso20022Error::new(
                    Iso20022ErrorCode::UnknownExternalCode,
                    "External code entries cannot be empty or whitespace.",
                ));
            }
            set.insert(code.to_owned());
        }
        self.external_lists.insert(list_name.to_owned(), set);
        Ok(())
    }

    /// Builds an immutable [`Iso20022CodeListProvider`] snapshot.
    #[must_use]
    pub fn build(self) -> Iso20022CodeListProvider {
        Iso20022CodeListProvider {
            version: self.version,
            effective_date: self.effective_date,
            currencies: self.currencies,
            external_lists: self.external_lists,
        }
    }
}
