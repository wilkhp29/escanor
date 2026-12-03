use clap::Parser;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Parser, Debug)]
#[command(name = "escanor", about = "Orquestra recon somente em ativos autorizados")]
struct Args {
    /// Domínio raiz autorizado (ex.: example.com)
    #[arg(short = 'u', long = "url", value_name = "DOMINIO", required = true)]
    domain: String,
    /// Diretório para os resultados
    #[arg(short, long, default_value = "recon-output")]
    output: PathBuf,
    /// Arquivo persistente com hosts exatos e curingas autorizados
    #[arg(long)]
    scope_file: Option<PathBuf>,
    /// Apenas imprime os comandos; não executa scanners
    #[arg(long)]
    dry_run: bool,
    /// Caminhos alternativos dos binários
    #[arg(long, default_value = "subfinder")]
    subfinder: String,
    #[arg(long, default_value = "httpx-toolkit")]
    httpx: String,
    #[arg(long, default_value = "subzy")]
    subzy: String,
    #[arg(long, default_value = "nuclei")]
    nuclei: String,
    /// Não atualizar templates do Nuclei nesta execução
    #[arg(long)]
    skip_template_update: bool,
    /// Concorrência do httpx ProjectDiscovery e nuclei
    #[arg(long, default_value_t = 10)]
    concurrency: usize,
    /// Taxa máxima do nuclei (req/s)
    #[arg(long, default_value_t = 5)]
    rate_limit: usize,
    /// Executa apenas templates nuclei com estas tags (ex.: misconfig,exposure)
    #[arg(long)]
    nuclei_tags: Option<String>,
}

fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.split('.').count() >= 2
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn run(program: &str, args: &[String], dry_run: bool) -> Result<(), String> {
    if dry_run {
        eprintln!("$ {} {}", program, args.join(" "));
        return Ok(());
    }
    eprintln!("[>] {program}");
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("não foi possível executar {program}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        return Err(format!("{program} terminou com código {}: {detail}", output.status));
    }
    Ok(())
}

#[derive(Debug)]
struct Scope {
    exact: BTreeSet<String>,
    wildcards: BTreeSet<String>,
    excluded_exact: BTreeSet<String>,
    excluded_wildcards: BTreeSet<String>,
}

fn label_glob_matches(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut pi, mut vi, mut star, mut retry) = (0, 0, None, 0);
    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            retry = vi;
        } else if let Some(star_at) = star {
            retry += 1;
            vi = retry;
            pi = star_at + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' { pi += 1; }
    pi == p.len()
}

fn host_glob_matches(pattern: &str, host: &str) -> bool {
    let pattern_labels: Vec<_> = pattern.split('.').collect();
    let host_labels: Vec<_> = host.split('.').collect();
    pattern_labels.len() == host_labels.len()
        && pattern_labels.iter().zip(host_labels).all(|(p, h)| label_glob_matches(p, h))
}

impl Scope {
    fn load(path: &Path, root: &str) -> Result<Self, String> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("falha ao criar diretório do escopo: {e}"))?;
            }
            fs::write(path, format!("# Hosts explicitamente autorizados para este programa\n{root}\n"))
                .map_err(|e| format!("falha ao criar arquivo de escopo: {e}"))?;
            eprintln!("[i] Escopo novo em {} (somente o host raiz está incluído).", path.display());
        }
        let file = File::open(path).map_err(|e| format!("falha ao abrir escopo {}: {e}", path.display()))?;
        let mut scope = Scope {
            exact: BTreeSet::new(),
            wildcards: BTreeSet::new(),
            excluded_exact: BTreeSet::new(),
            excluded_wildcards: BTreeSet::new(),
        };
        for (index, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            let entry = line.split('#').next().unwrap_or_default().trim().trim_end_matches('.').to_ascii_lowercase();
            if entry.is_empty() { continue; }
            let excluded = entry.starts_with('!');
            let host = entry.strip_prefix('!').unwrap_or(&entry);
            let has_wildcard = host.contains('*');
            let candidate = host.replace('*', "a");
            if !valid_domain(&candidate) || !(candidate == root || candidate.strip_suffix(root).is_some_and(|p| p.ends_with('.'))) {
                return Err(format!("entrada inválida ou fora de -u em {}:{}: {host}", path.display(), index + 1));
            }
            match (excluded, has_wildcard) {
                (false, false) => { scope.exact.insert(host.to_string()); }
                (false, true) => { scope.wildcards.insert(host.to_string()); }
                (true, false) => { scope.excluded_exact.insert(host.to_string()); }
                (true, true) => { scope.excluded_wildcards.insert(host.to_string()); }
            }
        }
        if scope.exact.is_empty() && scope.wildcards.is_empty() {
            return Err(format!("o arquivo de escopo {} não contém hosts", path.display()));
        }
        Ok(scope)
    }

    fn allows_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let included = self.exact.contains(&host) || self.wildcards.iter().any(|pattern| host_glob_matches(pattern, &host));
        let excluded = self.excluded_exact.contains(&host)
            || self.excluded_wildcards.iter().any(|pattern| host_glob_matches(pattern, &host));
        included && !excluded
    }

    fn regex(&self) -> String {
        let mut patterns = Vec::new();
        for host in &self.exact {
            patterns.push(format!(r"https?://{}(:[0-9]+)?/", regex_escape(host)));
        }
        for host in &self.wildcards {
            let regex = regex_escape(host).replace('*', r"[A-Za-z0-9-]*");
            patterns.push(format!(r"https?://{}(:[0-9]+)?/", regex));
        }
        format!(r"^({})", patterns.join("|"))
    }

    fn exclusion_regex(&self) -> Option<String> {
        let mut patterns = Vec::new();
        for host in &self.excluded_exact {
            patterns.push(format!(r"https?://{}(:[0-9]+)?/", regex_escape(host)));
        }
        for host in &self.excluded_wildcards {
            let regex = regex_escape(host).replace('*', r"[A-Za-z0-9-]+");
            patterns.push(format!(r"https?://{}(:[0-9]+)?/", regex));
        }
        (!patterns.is_empty()).then(|| format!(r"^({})", patterns.join("|")))
    }
}

fn regex_escape(value: &str) -> String {
    value.replace('.', r"\.")
}

fn filter_subdomains(input: &Path, output: &Path, scope: &Scope, root: &str) -> Result<usize, String> {
    let file = File::open(input).map_err(|e| format!("falha ao abrir subdomínios: {e}"))?;
    let mut hosts = BTreeSet::new();
    hosts.extend(scope.exact.iter().cloned());
    if scope.allows_host(root) { hosts.insert(root.to_string()); }
    for line in BufReader::new(file).lines() {
        let host = line.map_err(|e| e.to_string())?.trim().replace(r"\.", ".").trim_end_matches('.').to_ascii_lowercase();
        if scope.allows_host(&host) { hosts.insert(host); }
    }
    let mut out = File::create(output).map_err(|e| format!("falha ao criar lista dentro do escopo: {e}"))?;
    for host in &hosts { writeln!(out, "{host}").map_err(|e| e.to_string())?; }
    Ok(hosts.len())
}

fn extract_urls(input: &Path, output: &Path, scope: &Scope) -> Result<usize, String> {
    let file = File::open(input).map_err(|e| format!("falha ao abrir saída httpx: {e}"))?;
    let mut out = File::create(output).map_err(|e| format!("falha ao criar lista de URLs: {e}"))?;
    let mut count = 0;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(url) = v.get("url").and_then(Value::as_str) {
                if (url.starts_with("http://") || url.starts_with("https://")) && in_scope(url, scope) {
                    writeln!(out, "{url}").map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

fn in_scope(url: &str, scope: &Scope) -> bool {
    let Some((_, rest)) = url.split_once("://") else { return false };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default()
        .split(':').next().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
    scope.allows_host(&host)
}

fn collect_katana_urls(value: &Value, scope: &Scope, urls: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "url" || key == "endpoint" {
                    if let Some(url) = child.as_str() {
                        if (url.starts_with("http://") || url.starts_with("https://")) && in_scope(url, scope) {
                            urls.insert(url.to_string());
                        }
                    }
                }
                collect_katana_urls(child, scope, urls);
            }
        }
        Value::Array(items) => for item in items { collect_katana_urls(item, scope, urls); },
        _ => {}
    }
}

fn merge_crawl_urls(crawl_jsonl: &Path, live_urls: &Path, merged: &Path, scope: &Scope) -> Result<usize, String> {
    let mut urls = BTreeSet::new();
    for path in [live_urls, crawl_jsonl] {
        let file = File::open(path).map_err(|e| format!("falha ao abrir {}: {e}", path.display()))?;
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| e.to_string())?;
            if path == live_urls {
                let url = line.trim();
                if in_scope(url, scope) { urls.insert(url.to_string()); }
            } else if let Ok(value) = serde_json::from_str::<Value>(&line) {
                collect_katana_urls(&value, scope, &mut urls);
            }
        }
    }
    let mut out = File::create(merged).map_err(|e| format!("falha ao criar lista de alvos: {e}"))?;
    for url in &urls { writeln!(out, "{url}").map_err(|e| e.to_string())?; }
    Ok(urls.len())
}

fn canonical_tag(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_alphanumeric()).flat_map(char::to_lowercase).collect()
}

fn available_nuclei_tags(program: &str) -> Result<BTreeSet<String>, String> {
    let output = Command::new(program).arg("-tgl").output()
        .map_err(|e| format!("não foi possível listar tags do Nuclei: {e}"))?;
    if !output.status.success() {
        return Err(format!("não foi possível listar tags do Nuclei: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let tags = text.lines().filter_map(|line| {
        let (tag, count) = line.trim().rsplit_once(" (")?;
        count.strip_suffix(')')?.parse::<usize>().ok()?;
        Some(tag.trim().to_ascii_lowercase())
    }).collect();
    Ok(tags)
}

fn host_from_url(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?;
    Some(authority.rsplit('@').next()?.split(':').next()?.trim_end_matches('.').to_ascii_lowercase())
}

fn tags_for_technologies(technologies: &[Value], available: &BTreeSet<String>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for technology in technologies.iter().filter_map(Value::as_str) {
        let compact = canonical_tag(technology);
        if !compact.is_empty() { names.insert(compact); }
        for word in technology.split(|c: char| !c.is_ascii_alphanumeric()) {
            let word = canonical_tag(word);
            if word.len() >= 3 { names.insert(word); }
        }
    }
    available.iter().filter(|tag| {
        let canonical = canonical_tag(tag);
        names.contains(&canonical)
    }).cloned().collect()
}

fn write_technology_target_groups(
    httpx_jsonl: &Path,
    scan_urls: &Path,
    output_dir: &Path,
    scope: &Scope,
    available_tags: &BTreeSet<String>,
) -> Result<Vec<(String, PathBuf)>, String> {
    let mut host_tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let file = File::open(httpx_jsonl).map_err(|e| e.to_string())?;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let Ok(value) = serde_json::from_str::<Value>(&line) else { continue };
        let Some(host) = value.get("host").and_then(Value::as_str)
            .or_else(|| value.get("input").and_then(Value::as_str)) else { continue };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if !scope.allows_host(&host) { continue; }
        let Some(technologies) = value.get("tech").and_then(Value::as_array) else { continue };
        let tags = tags_for_technologies(technologies, available_tags);
        if !tags.is_empty() { host_tags.entry(host).or_default().extend(tags); }
    }

    let mut grouped_urls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let file = File::open(scan_urls).map_err(|e| e.to_string())?;
    for line in BufReader::new(file).lines() {
        let url = line.map_err(|e| e.to_string())?;
        let Some(host) = host_from_url(&url) else { continue };
        if !scope.allows_host(&host) { continue; }
        if let Some(tags) = host_tags.get(&host) {
            let tag_list = tags.iter().cloned().collect::<Vec<_>>().join(",");
            grouped_urls.entry(tag_list).or_default().insert(url);
        }
    }

    let mut groups = Vec::new();
    for (index, (tags, urls)) in grouped_urls.into_iter().enumerate() {
        let path = output_dir.join(format!("nuclei-tech-targets-{}.txt", index + 1));
        let mut output = File::create(&path).map_err(|e| e.to_string())?;
        for url in urls { writeln!(output, "{url}").map_err(|e| e.to_string())?; }
        groups.push((tags, path));
    }
    Ok(groups)
}

fn merge_nuclei_outputs(inputs: &[PathBuf], output_path: &Path) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut output = File::create(output_path).map_err(|e| e.to_string())?;
    for input in inputs {
        if !input.exists() { continue; }
        let file = File::open(input).map_err(|e| e.to_string())?;
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let value = serde_json::from_str::<Value>(&line)
                .map_err(|e| format!("JSON inválido em {}: {e}", input.display()))?;
            if seen.insert(finding_key(&value, &line)) {
                writeln!(output, "{line}").map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn finding_key(value: &Value, fallback: &str) -> String {
    let template = value.get("template-id").and_then(Value::as_str).unwrap_or_default();
    let matched = value.get("matched-at").and_then(Value::as_str)
        .or_else(|| value.get("host").and_then(Value::as_str)).unwrap_or_default();
    let name = value.pointer("/info/name").and_then(Value::as_str).unwrap_or_default();
    if template.is_empty() && matched.is_empty() { fallback.trim().to_string() }
    else { format!("{template}|{matched}|{name}") }
}

fn update_finding_history(current: &Path, history: &Path, new_findings: &Path) -> Result<usize, String> {
    let mut known = BTreeSet::new();
    if history.exists() {
        let file = File::open(history).map_err(|e| e.to_string())?;
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let value = serde_json::from_str::<Value>(&line).map_err(|e| format!("JSON inválido em {}: {e}", history.display()))?;
            known.insert(finding_key(&value, &line));
        }
    }
    let mut history_file = fs::OpenOptions::new().create(true).append(true).open(history).map_err(|e| e.to_string())?;
    let current_file = File::open(current).map_err(|e| format!("falha ao abrir achados atuais: {e}"))?;
    let mut new_file = File::create(new_findings).map_err(|e| e.to_string())?;
    let mut newly_found = 0;
    for line in BufReader::new(current_file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let value = serde_json::from_str::<Value>(&line).map_err(|e| format!("JSON inválido em {}: {e}", current.display()))?;
        let key = finding_key(&value, &line);
        if !key.is_empty() && known.insert(key) {
            writeln!(new_file, "{line}").map_err(|e| e.to_string())?;
            newly_found += 1;
            writeln!(history_file, "{line}").map_err(|e| e.to_string())?;
        }
    }
    Ok(newly_found)
}

fn main() -> Result<(), String> {
    let args = Args::parse();
    let domain = args.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err("domínio inválido; informe um domínio raiz em formato DNS".into());
    }
    if args.concurrency == 0 || args.rate_limit == 0 {
        return Err("concurrency e rate-limit devem ser maiores que zero".into());
    }
    if args.dry_run {
        let subs = args.output.join("subdomains.txt");
        let subfinder_args = vec!["-d".into(), domain.clone(), "-silent".into(), "-o".into(), subs.display().to_string()];
        run(&args.subfinder, &subfinder_args, true)?;
        return Ok(());
    }
    fs::create_dir_all(&args.output).map_err(|e| format!("falha ao criar diretório: {e}"))?;
    let scope_path = args.scope_file.clone().unwrap_or_else(|| args.output.join(format!("{domain}.scope.txt")));
    let scope = Scope::load(&scope_path, &domain)?;
    eprintln!("[i] Escopo: {}", scope_path.display());

    let subs = args.output.join("subdomains.txt");
    let scoped_subs = args.output.join("scoped-subdomains.txt");
    let live_jsonl = args.output.join("httpx.jsonl");
    let live_urls = args.output.join("live-urls.txt");
    let crawl_jsonl = args.output.join("katana.jsonl");
    let scan_urls = args.output.join("scan-urls.txt");
    let takeover = args.output.join("subzy.json");
    let findings = args.output.join("nuclei.jsonl");
    let finding_history = args.output.join("nuclei-history.jsonl");
    let new_findings = args.output.join("new-findings.jsonl");
    let subfinder_args = vec!["-d".into(), domain.clone(), "-silent".into(), "-o".into(), subs.display().to_string()];
    run(&args.subfinder, &subfinder_args, false)?;

    let sub_count = filter_subdomains(&subs, &scoped_subs, &scope, &domain)?;
    if sub_count == 0 { eprintln!("Nenhum subdomínio encontrado; encerrando."); return Ok(()); }
    eprintln!("[i] Hosts autorizados: {sub_count}");
    let httpx_args = vec!["-l".into(), scoped_subs.display().to_string(), "-json".into(), "-silent".into(), "-tech-detect".into(), "-threads".into(), args.concurrency.to_string(), "-rate-limit".into(), args.rate_limit.to_string(), "-o".into(), live_jsonl.display().to_string()];
    run(&args.httpx, &httpx_args, false)?;
    let live_count = extract_urls(&live_jsonl, &live_urls, &scope)?;
    eprintln!("[i] Hosts autorizados: {sub_count} | HTTP ativos: {live_count}");
    if live_count == 0 { eprintln!("Nenhum serviço HTTP ativo; encerrando."); return Ok(()); }

    let subzy_args = vec!["run".into(), "--targets".into(), live_urls.display().to_string(), "--output".into(), takeover.display().to_string(), "--concurrency".into(), args.concurrency.to_string()];
    run(&args.subzy, &subzy_args, false)?;
    let scope_regex = scope.regex();
    let mut katana_args = vec!["-list".into(), live_urls.display().to_string(), "-jsonl".into(), "-silent".into(), "-jc".into(), "-xhr".into(), "-kb-endpoints".into(), "-fs".into(), "fqdn".into(), "-cs".into(), scope_regex.clone(), "-rl".into(), args.rate_limit.to_string(), "-o".into(), crawl_jsonl.display().to_string()];
    if let Some(excluded) = scope.exclusion_regex() { katana_args.extend(["-cos".into(), excluded]); }
    run("katana", &katana_args, false)?;
    let scanned = merge_crawl_urls(&crawl_jsonl, &live_urls, &scan_urls, &scope)?;
    eprintln!("[i] URLs no escopo encontradas: {scanned}");

    if !args.skip_template_update {
        let update_args = vec!["-update-templates".into()];
        run(&args.nuclei, &update_args, false)?;
    }
    let base_findings = args.output.join("nuclei-general.jsonl");
    File::create(&base_findings).map_err(|e| format!("falha ao preparar saída do Nuclei: {e}"))?;
    let mut general_args = vec!["-list".into(), scan_urls.display().to_string(), "-jsonl".into(), "-silent".into(), "-dast".into(), "-fuzz-aggression".into(), "low".into(), "-fuzz-scope".into(), scope_regex, "-exclude-tags".into(), "dos,intrusive".into(), "-c".into(), args.concurrency.to_string(), "-rl".into(), args.rate_limit.to_string(), "-o".into(), base_findings.display().to_string()];
    if let Some(excluded) = scope.exclusion_regex() { general_args.extend(["-fuzz-out-scope".into(), excluded]); }
    if let Some(tags) = args.nuclei_tags.as_ref() { general_args.extend(["-tags".into(), tags.clone()]); }
    run(&args.nuclei, &general_args, false)?;

    let available_tags = available_nuclei_tags(&args.nuclei)?;
    let groups = write_technology_target_groups(&live_jsonl, &scan_urls, &args.output, &scope, &available_tags)?;
    let mut nuclei_outputs = vec![base_findings];
    for (index, (tags, targets)) in groups.iter().enumerate() {
        let host_findings = args.output.join(format!("nuclei-tech-{}.jsonl", index + 1));
        File::create(&host_findings).map_err(|e| e.to_string())?;
        let tech_args = vec!["-list".into(), targets.display().to_string(), "-jsonl".into(), "-silent".into(), "-tags".into(), tags.clone(), "-exclude-tags".into(), "dos,intrusive".into(), "-c".into(), args.concurrency.to_string(), "-rl".into(), args.rate_limit.to_string(), "-o".into(), host_findings.display().to_string()];
        eprintln!("[i] Nuclei por tecnologia {}/{} | tags: {}", index + 1, groups.len(), tags);
        run(&args.nuclei, &tech_args, false)?;
        nuclei_outputs.push(host_findings);
    }
    eprintln!("[i] Grupos de tecnologia detectados: {}", groups.len());
    merge_nuclei_outputs(&nuclei_outputs, &findings)?;
    let newly_found = update_finding_history(&findings, &finding_history, &new_findings)?;
    eprintln!("[✓] Concluído | achados novos: {newly_found} | relatório: {}", findings.display());
    Ok(())
}
