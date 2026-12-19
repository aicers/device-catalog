//! Where the signing key and the `release` environment may be used.

use std::{collections::BTreeMap, fs};

use serde_json::{Value, json};

const WORKFLOWS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../.github/workflows");
const KEY: &str = "DEVICE_CATALOG_SIGNING_KEY";

/// Every workflow of the repository by file name, as text and parsed.
fn workflows() -> BTreeMap<String, (String, Value)> {
    fs::read_dir(WORKFLOWS)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let text = fs::read_to_string(entry.path()).unwrap();
            let value = serde_saphyr::from_str(&text).unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, (text, value))
        })
        .collect()
}

fn names_key(part: &Value) -> bool {
    part.to_string().to_uppercase().contains(KEY)
}

#[test]
fn only_the_release_job_uses_the_environment_and_the_key() {
    let mut environments = Vec::new();
    let mut key_holders = Vec::new();
    for (name, (text, workflow)) in workflows() {
        // Ways to reach every secret without naming one. GitHub reads the
        // names of secrets and functions without regard to case.
        let spaceless: String = text.to_lowercase().split_whitespace().collect();
        for way in ["secrets:inherit", "tojson(secrets)", "secrets["] {
            assert!(!spaceless.contains(way), "{name}: {way}");
        }

        let mut outside = workflow;
        let jobs = outside.as_object_mut().unwrap().remove("jobs").unwrap();
        assert!(!names_key(&outside), "{name}");
        for (id, job) in jobs.as_object().unwrap() {
            if let Some(environment) = job.get("environment") {
                environments.push((name.clone(), id.clone(), environment.clone()));
            }
            if names_key(job) {
                key_holders.push((name.clone(), id.clone()));
            }
        }
    }
    let (file, job) = ("release.yml".to_owned(), "release".to_owned());
    assert_eq!(
        environments,
        [(file.clone(), job.clone(), json!("release"))]
    );
    assert_eq!(key_holders, [(file, job)]);
}

#[test]
fn a_release_runs_on_a_version_tag_alone() {
    let workflows = workflows();
    let (_, release) = &workflows["release.yml"];
    assert_eq!(release["on"], json!({"push": {"tags": ["v*"]}}));
    assert_eq!(release["jobs"].as_object().unwrap().len(), 1);

    // One step sees the key, and it runs the sign command and nothing else.
    let steps = release["jobs"]["release"]["steps"].as_array().unwrap();
    let mut with_key = steps.iter().filter(|step| names_key(step));
    let step = with_key.next().unwrap();
    assert!(with_key.next().is_none());
    assert_eq!(
        step["run"],
        "target/release/device-catalog sign \"${PACK}\""
    );
}

#[test]
fn the_gate_waits_for_every_other_job() {
    let workflows = workflows();
    let (_, ci) = &workflows["ci.yml"];
    let jobs = ci["jobs"].as_object().unwrap();
    let mut others: Vec<_> = jobs.keys().filter(|id| *id != "gate").collect();
    others.sort_unstable();
    let mut needs: Vec<_> = jobs["gate"]["needs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    needs.sort_unstable();
    assert_eq!(needs, others);
    assert_eq!(ci["permissions"], json!({"contents": "read"}));
}

#[test]
fn the_source_update_writes_only_to_propose_and_needs_no_secret() {
    let workflows = workflows();
    let (text, update) = &workflows["update-sources.yml"];
    assert_eq!(
        update["on"],
        json!({"schedule": [{"cron": "0 5 * * 1"}], "workflow_dispatch": null})
    );
    assert_eq!(update["permissions"], json!({}));
    let jobs = update["jobs"].as_object().unwrap();
    assert_eq!(jobs.len(), 3);
    assert_eq!(
        jobs["find"]["permissions"],
        json!({"contents": "read", "pull-requests": "read"})
    );
    assert_eq!(jobs["update"]["permissions"], json!({"contents": "read"}));
    assert_eq!(
        jobs["propose"]["permissions"],
        json!({"contents": "write", "pull-requests": "write"})
    );
    assert_eq!(jobs["update"]["needs"], "find");
    assert_eq!(jobs["propose"]["needs"], json!(["find", "update"]));
    // The update is built on the head of the open update pull request, and
    // proposed only while that is still the head.
    let steps = jobs["update"]["steps"].as_array().unwrap();
    assert!(steps.iter().any(|step| {
        step["with"]["ref"] == "${{ needs.find.outputs.commit }}"
            && step["with"]["persist-credentials"] == false
    }));
    let propose = jobs["propose"]["steps"].as_array().unwrap();
    assert!(
        propose
            .iter()
            .any(|step| step["env"]["BUILT_ON"] == "${{ needs.find.outputs.open }}")
    );
    // Both build on, and a new pull request's branch is made from, the
    // commit of `main` that `find` saw.
    let main = "${{ needs.find.outputs.main }}";
    assert_eq!(jobs["update"]["steps"][0]["with"]["ref"], main);
    assert_eq!(jobs["propose"]["steps"][0]["with"]["ref"], main);
    assert!(propose.iter().any(|step| step["env"]["BASE"] == main));
    // The default token is the only credential, and nothing starts CI.
    assert!(!text.contains("secrets"));
    assert!(!text.to_lowercase().contains("gh workflow"));
    for job in jobs.values() {
        assert!(job["permissions"].get("actions").is_none());
    }
    // The jobs that only read keep no credential in their checkouts.
    for job in ["find", "update"] {
        let checkout = &jobs[job]["steps"][0];
        assert_eq!(checkout["with"]["persist-credentials"], false, "{job}");
    }
}
