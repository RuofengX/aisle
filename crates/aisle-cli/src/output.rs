//! 面向人的输出层：错误解释、纯文本表格、键值列表。
//!
//! TUI 与 plain 模式都复用这里的文字；所有输出均不包含令牌正文或任何私钥。

use crate::error::{AdminError, CliError};

/// 把任意 CLI 错误整理为人话（原因 + 建议动作）。
pub fn explain_error(err: &CliError) -> String {
    err.human()
}

/// 把管理错误整理为人话（供 CLI 与 TUI 复用）。
pub fn explain_admin_error(err: &AdminError) -> String {
    err.explain()
}

/// 将表格按列宽对齐渲染为纯文本（等宽终端下可直接阅读）。
///
/// 空行集返回空字符串。列宽按字符个数（而非字节数）计算，中文字符宽度差异
/// 留给阅读体验，不作为对齐硬保证。
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    if headers.is_empty() {
        return String::new();
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(idx) {
                *width = (*width).max(display_width(cell));
            }
        }
    }
    let mut out = String::new();
    push_row(&mut out, headers.iter().map(|s| *s).collect(), &widths);
    for width in &widths {
        for _ in 0..*width {
            out.push('-');
        }
        out.push_str("  ");
    }
    out.pop();
    out.pop();
    out.push('\n');
    for row in rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        push_row(&mut out, cells, &widths);
    }
    out
}

fn push_row(out: &mut String, cells: Vec<&str>, widths: &[usize]) {
    for (idx, width) in widths.iter().enumerate() {
        let cell = cells.get(idx).copied().unwrap_or("");
        out.push_str(cell);
        if idx + 1 < widths.len() {
            for _ in display_width(cell)..*width {
                out.push(' ');
            }
            out.push_str("  ");
        }
    }
    out.push('\n');
}

/// 渲染 `键: 值` 列表，供 `status` 等概览输出使用。
pub fn render_kv(pairs: &[(&str, String)]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let width = pairs
        .iter()
        .map(|(key, _)| display_width(key))
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (key, value) in pairs {
        out.push_str(key);
        for _ in display_width(key)..width {
            out.push(' ');
        }
        out.push_str(": ");
        out.push_str(value);
        out.push('\n');
    }
    out
}

/// 将可能含秘密的文本掩码成仅保留长度的占位符。
///
/// 用于日志输出：调用方如果误传入令牌或私钥文本，也不会落成明文。
pub fn redact_secret(secret: &str) -> String {
    if secret.is_empty() {
        "<空>".to_string()
    } else {
        format!("<已隐藏，共 {} 字节>", secret.len())
    }
}

/// 权限审批的纯文本摘要行：资源 / 操作 / 申请人 / 状态。
pub fn render_capability_review_rights(rights: &[String]) -> String {
    if rights.is_empty() {
        "（未声明任何额外权限）".to_string()
    } else {
        rights.join("、")
    }
}

/// 非 TTY 下的 plain 模式标志：只要不是 `--plain` 且 stdout 是终端就允许 TUI。
pub fn should_use_tui(plain: bool, force_no_tui: bool) -> bool {
    if plain || force_no_tui {
        return false;
    }
    is_stdout_tty()
}

/// 判断标准输出是否为终端。
pub fn is_stdout_tty() -> bool {
    // SAFETY: `isatty` 只读文件描述符状态，不改变进程状态。
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

fn display_width(s: &str) -> usize {
    // 粗略估算：CJK 字符占 2 列，其余 1 列。
    s.chars()
        .map(|c| if is_wide(c) { 2 } else { 1 })
        .sum()
}

fn is_wide(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F
        | 0x2E80..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE6F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x20000..=0x3FFFD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_aligns_plain_columns() {
        let text = render_table(
            &["NAME", "STATE"],
            &[
                vec!["node-a".to_string(), "online".to_string()],
                vec!["n2".to_string(), "offline".to_string()],
            ],
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("NAME"));
        assert!(lines[1].starts_with("------"));
        assert!(lines[2].starts_with("node-a"));
        assert!(lines[2].ends_with("online"));
        assert!(lines[3].ends_with("offline"));
    }

    #[test]
    fn kv_and_redaction_work() {
        let text = render_kv(&[("节点", "node-a".to_string()), ("状态", "online".to_string())]);
        assert!(text.contains("节点"));
        assert!(text.contains("online"));
        assert_eq!(redact_secret(""), "<空>");
        assert!(redact_secret("secret-token").contains("已隐藏"));
    }

    #[test]
    fn admin_errors_render_with_reason_and_suggestion() {
        let voter = AdminError::VoterInsufficient {
            required: 3,
            online: 1,
            shard: Some("0".into()),
        };
        let text = explain_admin_error(&voter);
        assert!(text.contains("voter 数为 3"));
        assert!(text.contains("仅 1 台"));
        assert!(text.contains("建议" ) || text.contains("请"));

        let perm = AdminError::PermissionDenied { detail: "缺少 kv:read".into() };
        let text = explain_admin_error(&perm);
        assert!(text.contains("权限不足"));
        assert!(text.contains("cap grant"));

        let root = AdminError::RootAuthorizationRequired { detail: "未解锁".into() };
        assert!(explain_admin_error(&root).contains("根钥"));

        let unavailable = AdminError::Unavailable { detail: "connection refused".into() };
        assert!(explain_admin_error(&unavailable).contains("aisle up"));
    }
}
