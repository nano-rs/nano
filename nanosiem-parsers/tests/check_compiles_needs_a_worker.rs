// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6314: a process without a parser worker refuses to check a program. It must not compile it
//! in its own memory instead. In a file of its own, because the permission for test harnesses and
//! the registered worker are per process.

use nanosiem_parsers::parsers::test_sandbox::CompileCheck;
use nanosiem_parsers::parsers::VrlValidator;

#[tokio::test]
async fn a_process_without_a_worker_checks_nothing() {
    let verdict = VrlValidator::new().check_compiles(vec![CompileCheck::PlanProgram(".n = 1".into())]).await;
    assert!(verdict.is_err(), "must be refused as not checked: {verdict:?}");
}
