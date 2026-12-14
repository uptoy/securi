export function createDbConsentLedgerIO(database, seedText = null) {
    return {
        read() {
            return Promise.resolve(database.readConsentLedgerText() ?? seedText);
        },
        write(text) {
            database.replaceConsentLedgerText(text);
            return Promise.resolve();
        },
    };
}
export function createDbConsentAppendSinkIO(database) {
    return {
        appendLine(line) {
            database.appendConsentDenialText(line);
            return Promise.resolve();
        },
    };
}
