/**
 * @NApiVersion 2.1
 * @NScriptType ScheduledScript
 *
 * Montera - BOA UAT PGP sign + encrypt for ACH and IAT (cross-border) files.
 * One deployment. Each run processes the ACH flow first, then the IAT flow.
 * Each flow only reads, writes and archives in its own folders, and tags outputs
 * with its own description prefix, so files from the two flows never mix.
 *
 *   Flow | Pending Sign (source) | Pending SFTP (output) | Archive
 *   ACH  | 3934                  | 3935                  | 3937
 *   IAT  | 3954                  | 3953                  | 3952
 *
 * The ACH description prefix is unchanged from the original ACH-only script, so outputs
 * it already created are still recognised and never re-encrypted.
 */
define(['N/file', 'N/pgp', 'N/runtime', 'N/search', 'N/crypto', 'N/encode', 'N/log'],
    (file, pgp, runtime, search, crypto, encode, log) => {
        const FLOWS = [
            {
                type: 'ACH',
                sourceFolderId: 4398,
                outputFolderId: 4399,
                archiveFolderId: 4400,
                descriptionPrefix: 'BOA UAT PGP encrypted ACH. Source ID '
            },
            {
                type: 'IAT',
                sourceFolderId: 4404,
                outputFolderId: 4405,
                archiveFolderId: 4406,
                descriptionPrefix: 'BOA UAT PGP encrypted IAT. Source ID '
            }
        ];

        const publicKeySecret = 'custsecret_boa_uat_pgp_public';
        const privateKeySecret = 'custsecret_pgp_private_key';
        // API Secret ID containing the private key passphrase, if required.
        const privateKeyPasswordSecret = 'custsecret_pgp_pass';
        const MIN_USAGE = 250;

        function loadSigningKey() {
            const options = { secret: { scriptId: privateKeySecret } };
            if (privateKeyPasswordSecret) {
                options.password = { scriptId: privateKeyPasswordSecret };
            }
            try {
                return pgp.loadKeyFromSecret(options);
            } catch (error) {
                if (error.name === 'PGP_THIS_KEY_IS_PASSWORD_PROTECTED') {
                    throw new Error('Set privateKeyPasswordSecret to the API Secret ID holding the PGP private key passphrase.');
                }
                throw error;
            }
        }

        function checkOutputName(flow, name) {
            const matches = search.create({
                type: 'file',
                filters: [['folder', 'anyof', flow.outputFolderId], 'AND', ['name', 'is', name]],
                columns: ['internalid']
            }).run().getRange({ start: 0, end: 1 });
            if (matches.length) {
                throw new Error(flow.type + ' output folder already contains ' + name + '. Original retained to avoid overwriting another file.');
            }
        }

        function archiveSource(flow, source) {
            source.folder = flow.archiveFolderId;
            source.save();
            log.audit({ title: 'Original ' + flow.type + ' file archived', details: { sourceId: source.id, archiveFolderId: flow.archiveFolderId } });
        }

        // NACHA envelope + flow-specific SEC checks. Never changes the file bytes.
        function validateFile(flow, content) {
            const records = content.split(/\r?\n/);
            if (records[records.length - 1] === '') records.pop();
            if (!records.length || records.some(line => line.length !== 94) ||
                !records[0].startsWith('101') || !records[records.length - 1].startsWith('9')) {
                throw new Error('Expected a NACHA text file with 94-character records.');
            }
            let batches = 0;
            for (let i = 0; i < records.length; i++) {
                const rec = records[i];
                if (rec.startsWith('5')) {
                    batches++;
                    const sec = rec.substring(50, 53);
                    if (flow.type === 'ACH' && sec === 'IAT') {
                        throw new Error('IAT batch on line ' + (i + 1) + '. IAT files belong in the IAT Pending Sign folder (3954).');
                    }
                    if (flow.type === 'IAT' && sec !== 'IAT') {
                        throw new Error('Batch on line ' + (i + 1) + ' is SEC ' + sec + ', not IAT. Domestic files belong in the ACH Pending Sign folder (3934).');
                    }
                } else if (flow.type === 'IAT' && rec.startsWith('6')) {
                    const addendaCount = Number(rec.substring(12, 16));
                    if (!(addendaCount >= 7) || rec.charAt(78) !== '1') {
                        throw new Error('IAT entry on line ' + (i + 1) + ' must carry at least 7 addenda (710-716).');
                    }
                    for (let a = 0; a < 7; a++) {
                        const add = records[i + 1 + a] || '';
                        if (add.substring(0, 3) !== '71' + a) {
                            throw new Error('IAT entry on line ' + (i + 1) + ' is missing addenda 71' + a + '.');
                        }
                    }
                }
            }
            if (!batches) throw new Error('No batch header found in ' + flow.type + ' file.');
        }

        function encryptFile(flow, sourceId, bankKey, signingKey, existingOutputs) {
            const source = file.load({ id: sourceId });
            if (Number(source.folder) !== flow.sourceFolderId) return 'skipped';
            const content = source.getContents();
            const hash = crypto.createHash({ algorithm: crypto.HashAlg.SHA256 });
            hash.update({ input: content, inputEncoding: encode.Encoding.UTF_8 });
            const digest = hash.digest({ outputEncoding: encode.Encoding.HEX });
            const outputName = source.name;
            const description = flow.descriptionPrefix + sourceId +
                '. Source SHA256 ' + digest + '. Secret ' + publicKeySecret + '. Signed with ' + privateKeySecret;

            if (existingOutputs.has(description)) {
                const existing = file.load({ id: existingOutputs.get(description) });
                const savedContent = existing.getContents();
                if (!savedContent.startsWith('-----BEGIN PGP MESSAGE-----')) {
                    throw new Error('Existing ' + flow.type + ' output ' + existing.id + ' is not an armored PGP message. Original retained.');
                }
                pgp.parseMessage({ value: savedContent });
                if (Number(existing.folder) === flow.outputFolderId && existing.name !== outputName) {
                    checkOutputName(flow, outputName);
                    existing.name = outputName;
                    existing.save();
                }
                archiveSource(flow, source);
                return 'recovered';
            }

            validateFile(flow, content);
            checkOutputName(flow, outputName);
            const armored = pgp.createMessageData({ content })
                .encrypt({ encryptionKeys: bankKey, signingKeys: signingKey }).asArmored();
            pgp.parseMessage({ value: armored });
            const outputId = file.create({
                name: outputName,
                fileType: file.Type.PLAINTEXT,
                contents: armored,
                encoding: file.Encoding.UTF8,
                folder: flow.outputFolderId,
                isOnline: false,
                description
            }).save();
            existingOutputs.set(description, outputId);
            log.audit({ title: flow.type + ' file signed and encrypted', details: { sourceId, outputId, outputFolderId: flow.outputFolderId, sourceHash: digest } });
            archiveSource(flow, source);
            return 'encrypted';
        }

        // Existing outputs for this flow, searched across all folders so moving an
        // output to Processed/archive does not cause it to be recreated.
        function loadExistingOutputs(flow) {
            const existingOutputs = new Map();
            const outputs = search.create({
                type: 'file', filters: [['description', 'startswith', flow.descriptionPrefix]],
                columns: ['description', search.createColumn({ name: 'internalid', sort: search.Sort.ASC })]
            }).runPaged({ pageSize: 1000 });
            for (const range of outputs.pageRanges) {
                for (const result of outputs.fetch({ index: range.index }).data) {
                    existingOutputs.set(result.getValue({ name: 'description' }), Number(result.id));
                }
            }
            return existingOutputs;
        }

        function listSourceIds(flow) {
            const sources = search.create({
                type: 'file', filters: [['folder', 'anyof', flow.sourceFolderId]],
                columns: [search.createColumn({ name: 'internalid', sort: search.Sort.ASC })]
            }).runPaged({ pageSize: 1000 });
            // Snapshot IDs before moving originals, since folder search pages are live.
            const sourceIds = [];
            for (const range of sources.pageRanges) {
                for (const result of sources.fetch({ index: range.index }).data) {
                    sourceIds.push(Number(result.id));
                }
            }
            return sourceIds;
        }

        function runFlow(flow, bankKey, signingKey) {
            const totals = { encrypted: 0, recovered: 0, skipped: 0, failed: 0, deferred: false };
            if (runtime.getCurrentScript().getRemainingUsage() < MIN_USAGE) {
                totals.deferred = true;
                return totals;
            }
            const existingOutputs = loadExistingOutputs(flow);
            const sourceIds = listSourceIds(flow);
            for (const sourceId of sourceIds) {
                if (runtime.getCurrentScript().getRemainingUsage() < MIN_USAGE) {
                    totals.deferred = true;
                    break;
                }
                try {
                    totals[encryptFile(flow, sourceId, bankKey, signingKey, existingOutputs)]++;
                } catch (error) {
                    totals.failed++;
                    log.error({
                        title: flow.type + ' processing failed for file ' + sourceId,
                        details: { name: error.name, message: error.message }
                    });
                }
            }
            log.audit({ title: 'BOA UAT ' + flow.type + ' PGP encryption summary', details: totals });
            return totals;
        }

        function execute() {
            // if (runtime.accountId !== '11644077') {
            //     throw new Error('This script is configured for Montera sandbox 11644077_SB1.');
            // }
            const bankKey = pgp.loadKeyFromSecret({ secret: { scriptId: publicKeySecret } });
            const signingKey = loadSigningKey();

            // ACH first, then IAT. A failure in one flow does not stop the other.
            const results = {};
            let failed = 0;
            for (const flow of FLOWS) {
                const totals = runFlow(flow, bankKey, signingKey);
                results[flow.type] = totals;
                failed += totals.failed;
            }
            log.audit({ title: 'BOA UAT PGP run summary', details: results });
            if (failed) {
                throw new Error(failed + ' file(s) failed processing. See execution log. Successful outputs were retained.');
            }
        }
        return { execute };
    });
