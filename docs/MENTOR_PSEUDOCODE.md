# TraceGuard — Mentor Pseudocode (Complete Workflow)

Language-independent pseudocode illustrating TraceGuard's end-to-end forensic workflow from evidence upload through integrity re-verification.

```text
PROCEDURE TRACEGUARD_WORKFLOW(uploaded_file, investigator_source_type, norm_config, correlation_window, report_options):

    // -------------------------------------------------------------------------
    // 1. ACCEPT & VALIDATE UPLOADED EVIDENCE FILE
    // -------------------------------------------------------------------------
    IF uploaded_file IS missing OR filename IS empty:
        REJECT with ERROR "Filename required"

    IF length(filename) > 255 OR contains_control_chars(filename) OR contains("%00", filename):
        REJECT with ERROR "Invalid characters in filename"

    IF contains_any(filename, ["/", "\\", ":", ".."]):
        REJECT with ERROR "Path traversal characters not allowed"

    ext = lowercase(extension_of(filename))
    IF ext NOT IN [".log", ".txt", ".json"]:
        REJECT with ERROR "Unsupported file extension"

    // -------------------------------------------------------------------------
    // 2. PRESERVE ORIGINAL BYTES & CALCULATE SHA-256 FINGERPRINT
    // -------------------------------------------------------------------------
    evidence_id = GENERATE_UNIQUE_ID("EV-<UTC_TIMESTAMP>-<RANDOM_HEX>")
    temp_path   = CREATE_TEMP_FILE(directory="storage/originals/")
    hasher      = INIT_SHA256()
    byte_count  = 0

    TRY:
        FOR EACH chunk OF size 1_MB IN uploaded_file:
            byte_count = byte_count + length(chunk)
            IF byte_count > 20_MB:
                CLEANUP temp_path
                REJECT with ERROR "Upload exceeds 20 MB limit"
            WRITE_EXACT_BYTES(temp_path, chunk)
            hasher.UPDATE(chunk)

        IF byte_count == 0:
            CLEANUP temp_path
            REJECT with ERROR "Empty file rejected"

        FLUSH_AND_FSYNC(temp_path)
        target_path = RESOLVE_CONTAINED_PATH("storage/originals/", evidence_id + ext)
        ATOMIC_MOVE_NO_OVERWRITE(temp_path, target_path)

        // Re-hash directly from disk to confirm write fidelity
        stored_hash = CALCULATE_SHA256_FROM_DISK(target_path)
        IF stored_hash != hasher.HEX_DIGEST():
            CLEANUP target_path
            REJECT with ERROR "Write fidelity check failed"
    CATCH error:
        CLEANUP temp_path (and target_path if newly created)
        FAIL safely

    // -------------------------------------------------------------------------
    // 3. STORE EVIDENCE METADATA & INITIAL CUSTODY RECORD
    // -------------------------------------------------------------------------
    IF investigator_source_type IS provided:
        source_type = VALIDATE_IN(investigator_source_type, ["linux_syslog", "apache_access", "firewall", "generic"])
    ELSE:
        source_type = DETECT_CONSERVATIVELY_BY_FILENAME(filename)   // defaults to "generic"

    BEGIN TRANSACTION:
        INSERT EvidenceRecord(evidence_id, filename, target_path, byte_count, stored_hash, source_type, status="COLLECTED")
        INSERT CustodyAction(evidence_id, action="EVIDENCE_COLLECTED", actor="traceguard-system", current_hash=stored_hash)
    COMMIT

    // -------------------------------------------------------------------------
    // 4. PARSE RECORDS & PRESERVE MALFORMED LINES AS PARSING GAPS
    // -------------------------------------------------------------------------
    IF source_type == "generic":
        RETURN ERROR "No parser registered for generic source type"

    parser        = GET_PARSER(source_type)     // syslog_parser | apache_parser | firewall_parser
    parsed_events = []
    parsing_gaps  = []

    OPEN target_path AS read_only_binary:
        FOR line_number, raw_bytes FROM 1 TO EOF:
            IF line_number == 1 AND starts_with(raw_bytes, UTF8_BOM):
                raw_bytes = strip_prefix(raw_bytes, UTF8_BOM)

            TRY:
                text_line = DECODE_UTF8(raw_bytes)
            CATCH UnicodeDecodeError:
                APPEND parsing_gaps: (line_number, latin1_repr(raw_bytes), parser.name, "Invalid UTF-8 byte sequence")
                CONTINUE

            IF text_line IS blank:
                CONTINUE

            result = parser.PARSE_LINE(text_line, line_number)
            IF result IS ParsedEvent:
                // Retain original_timestamp, raw_record, line_number; leave UTC fields NULL
                APPEND parsed_events: result
            ELSE:
                APPEND parsing_gaps: (line_number, result.raw_record, parser.name, result.failure_reason)

    // Repeat-safe replacement inside one transaction (never touches original file or baseline hash)
    BEGIN TRANSACTION:
        DELETE NormalizationGap WHERE evidence_id == evidence_id
        DELETE NormalizedEvent  WHERE evidence_id == evidence_id
        DELETE ParsingGap       WHERE evidence_id == evidence_id
        INSERT_ALL parsed_events INTO normalized_events
        INSERT_ALL parsing_gaps  INTO parsing_gaps
    COMMIT

    // -------------------------------------------------------------------------
    // 5. NORMALIZE TIMESTAMPS TO UTC & APPLY INVESTIGATOR CLOCK OFFSET
    // -------------------------------------------------------------------------
    VALIDATE norm_config.timezone AS valid IANA timezone (if provided)
    VALIDATE norm_config.reference_year IN [1970, 2100] (if provided)
    VALIDATE norm_config.clock_offset_seconds IN [-86400, +86400]
    VALIDATE norm_config.dst_fold IN [NULL, 0, 1]
    SAVE SourceConfiguration scoped strictly to evidence_id

    norm_gaps = []
    FOR EACH event IN parsed_events:
        IF event HAS embedded_timezone_offset (e.g., Apache +0530 or RFC5424):
            // Embedded offset always takes precedence over configured timezone
            utc_time = CONVERT_TO_UTC(event.original_timestamp, event.embedded_offset)
        ELSE IF event IS yearless (RFC3164 Syslog or documented Firewall):
            IF norm_config.reference_year IS NULL OR norm_config.timezone IS NULL:
                APPEND norm_gaps: (event, "missing_reference_year_or_timezone")
                CONTINUE
            local_dt = BUILD_LOCAL_DATETIME(norm_config.reference_year, event.original_timestamp)
            IF local_dt IS invalid_calendar_date:
                APPEND norm_gaps: (event, "invalid_calendar_date")
                CONTINUE
            IF local_dt IS nonexistent_dst_time:
                APPEND norm_gaps: (event, "nonexistent_dst_time")
                CONTINUE
            IF local_dt IS ambiguous_dst_time AND norm_config.dst_fold IS NULL:
                APPEND norm_gaps: (event, "ambiguous_dst_time")
                CONTINUE
            utc_time = CONVERT_TO_UTC(local_dt, norm_config.timezone, fold=norm_config.dst_fold)
        ELSE:
            APPEND norm_gaps: (event, "unresolved_timestamp")
            CONTINUE

        // Positive offset means source clock is ahead of reference clock
        corrected_utc = utc_time - SECONDS(norm_config.clock_offset_seconds)
        UPDATE event:
            normalized_timestamp_utc = utc_time
            corrected_timestamp_utc  = corrected_utc
            clock_offset_seconds     = norm_config.clock_offset_seconds

    BEGIN TRANSACTION:
        DELETE NormalizationGap WHERE evidence_id == evidence_id
        INSERT_ALL norm_gaps INTO normalization_gaps
        UPDATE normalized_events
    COMMIT

    // -------------------------------------------------------------------------
    // 6. BUILD UNIFIED CHRONOLOGICAL TIMELINE
    // -------------------------------------------------------------------------
    ordering_ts = COALESCE(corrected_timestamp_utc, normalized_timestamp_utc)
    timeline    = QUERY normalized_events WHERE ordering_ts IS NOT NULL
                        APPLY optional filters (time range, source, IP, user, host, search)
                        ORDER BY ordering_ts ASC, evidence_id ASC, source_line_number ASC
                        PAGINATE(page, page_size)
    unresolved  = QUERY normalized_events WHERE ordering_ts IS NULL   // kept strictly separate

    // -------------------------------------------------------------------------
    // 7. APPLY DETERMINISTIC CROSS-SOURCE CORRELATION RULES
    // -------------------------------------------------------------------------
    correlations = []
    GROUP events BY source_ip:
        // Rule A: Shared source IP across >= 2 evidence files or source types
        IF count_distinct(evidence_id) >= 2 OR count_distinct(source_type) >= 2:
            APPEND correlations: BUILD_CORRELATION("shared_source_ip", group_events, disclaimer=NON_VERDICT)

        timed = FILTER group_events WHERE ordering_ts IS NOT NULL
        // Rule B: Consecutive events within configurable window (default 300s, range 30..3600s)
        FOR EACH proximity_cluster OF timed WITHIN correlation_window:
            IF count_distinct(evidence_id) >= 2 OR count_distinct(source_type) >= 2:
                APPEND correlations: BUILD_CORRELATION("shared_ip_time_proximity", proximity_cluster, disclaimer=NON_VERDICT)

        // Rule C: Descriptive sequences (SSH fail->accept, HTTP 401->2xx/3xx, FW block->followup)
        DETECT_DESCRIPTIVE_SEQUENCES(timed, correlation_window) -> APPEND correlations (disclaimer=NON_VERDICT)

    // -------------------------------------------------------------------------
    // 8. CALCULATE PARSING-GAP ANALYTICS (SEPARATE FROM NORMALIZATION GAPS)
    // -------------------------------------------------------------------------
    attempted              = count(normalized_events) + count(parsing_gaps)
    parsing_success_pct    = (count(normalized_events) / attempted) * 100  IF attempted > 0 ELSE NULL
    gap_pct                = (count(parsing_gaps)      / attempted) * 100  IF attempted > 0 ELSE NULL
    norm_success_pct       = (count(resolved_events)   / count(normalized_events)) * 100 IF count(normalized_events) > 0 ELSE NULL
    GROUP gaps BY source_type, parser_name, category (keeping parsing vs normalization separate)

    // -------------------------------------------------------------------------
    // 9. GENERATE INCIDENT PDF REPORT (WITHOUT EXPOSING INTERNAL PATHS)
    // -------------------------------------------------------------------------
    DEDUPLICATE report_options.evidence_ids
    VALIDATE date_range (start_utc <= end_utc)
    report_id = GENERATE_UNIQUE_ID("RPT-<UTC_TIMESTAMP>-<RANDOM_HEX>")
    pdf_bytes = RENDER_REPORTLAB_PDF(
                    cover_page, executive_summary, investigation_details,
                    evidence_inventory_including_MISMATCH_and_MISSING,
                    timeline, separate_unresolved_section,
                    correlations_with_disclaimers,
                    separate_parsing_and_normalization_gaps,
                    investigator_notes, methodology_with_NIST_SP_800_86
                )
    pdf_sha256 = SHA256(pdf_bytes)
    ATOMIC_WRITE_NO_OVERWRITE("storage/processed/reports/" + report_id + ".pdf", pdf_bytes)
    INSERT GeneratedReport metadata (report_id, pdf_sha256, file_size, counts)

    // -------------------------------------------------------------------------
    // 10. VERIFY ORIGINAL EVIDENCE INTEGRITY (READ-ONLY)
    // -------------------------------------------------------------------------
    recalculated_hash = CALCULATE_SHA256_FROM_DISK(target_path)
    IF target_path IS missing OR unreadable:
        SET integrity_status = "MISSING"
    ELSE IF CONSTANT_TIME_EQUAL(stored_hash, recalculated_hash):
        SET integrity_status = "VERIFIED"
        INSERT CustodyAction(evidence_id, "HASH_VERIFIED", previous_hash=stored_hash, current_hash=recalculated_hash)
    ELSE:
        SET integrity_status = "MISMATCH"
        // NEVER replace stored_hash with recalculated_hash
        INSERT CustodyAction(evidence_id, "HASH_MISMATCH", previous_hash=stored_hash, current_hash=recalculated_hash)

    RETURN timeline, correlations, gap_analytics, report_id, integrity_status
END PROCEDURE
```
