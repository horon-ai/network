use horon_network_adapters::{Condition, MAX_SKILL_TEXT_BYTES, Permission, Skill, Step};
use serde_json::json;

fn skill() -> Skill {
    Skill::template("shout").unwrap()
}

#[test]
fn steps_apply_in_order() {
    let mut skill = skill();
    skill.steps = vec![
        Step::CollapseWhitespace {},
        Step::Replace {
            from: "cat".into(),
            to: "dog".into(),
        },
        Step::Uppercase {},
        Step::Truncate { max_chars: 7 },
        Step::Prefix { text: "> ".into() },
        Step::Suffix { text: "!".into() },
    ];
    assert_eq!(skill.run("  the \n cat  sat ").unwrap(), "> THE DOG!");
}

#[test]
fn constraints_and_conditions_refuse_to_run() {
    let mut limited = skill();
    limited.input.min_chars = 2;
    limited.input.max_chars = 3;
    assert_eq!(limited.run("가나다").unwrap(), "가나다");
    assert!(limited.run("a").is_err());
    assert!(limited.run("abcd").is_err());

    let mut output = skill();
    output.output.min_chars = 2;
    assert!(output.run("  a  ").is_err());

    let mut conditional = skill();
    conditional.conditions = vec![
        Condition::StartsWith { value: "go".into() },
        Condition::NotContains {
            value: "stop".into(),
        },
    ];
    assert!(conditional.run("go now").is_ok());
    assert!(conditional.run("wait").is_err());
    assert!(conditional.run("go stop").is_err());
}

#[test]
fn repeated_growth_is_stopped_at_the_size_limit() {
    let mut skill = skill();
    skill.input.max_chars = MAX_SKILL_TEXT_BYTES;
    skill.output.max_chars = MAX_SKILL_TEXT_BYTES;
    let grow = Step::Replace {
        from: "a".into(),
        to: "a".repeat(1024),
    };
    skill.steps = vec![grow; 32];
    assert!(skill.run("a").is_err());
}

#[test]
fn invalid_definitions_are_rejected() {
    let broken: [fn(&mut Skill); 7] = [
        |s| s.name = "../escape".into(),
        |s| s.version = "1.0".into(),
        |s| s.metadata.required_tools = vec!["shell".into()],
        |s| s.input.max_chars = 0,
        |s| s.output.min_chars = s.output.max_chars + 1,
        |s| {
            s.steps = vec![Step::Replace {
                from: String::new(),
                to: "x".into(),
            }]
        },
        |s| {
            s.conditions = vec![Condition::Contains {
                value: String::new(),
            }]
        },
    ];
    for (index, breakage) in broken.into_iter().enumerate() {
        let mut skill = skill();
        breakage(&mut skill);
        assert!(skill.validate().is_err(), "case {index}");
        assert!(skill.run("x").is_err(), "case {index}");
        assert!(skill.digest().is_err(), "case {index}");
    }
    assert!(Skill::template("Not Valid").is_err());
}

#[test]
fn unknown_fields_and_operations_cannot_be_smuggled_in() {
    let valid = serde_json::to_value(skill()).unwrap();
    for (pointer, value) in [
        ("/script", json!("rm -rf /")),
        ("/metadata/approved", json!(true)),
        ("/steps/0", json!({"op": "trim", "exec": "id"})),
        ("/steps/0", json!({"op": "shell"})),
    ] {
        let mut changed = valid.clone();
        match changed.pointer_mut(pointer) {
            Some(slot) => *slot = value,
            None => {
                let (parent, key) = pointer.rsplit_once('/').unwrap();
                changed.pointer_mut(parent).unwrap()[key] = value;
            }
        }
        assert!(
            serde_json::from_value::<Skill>(changed).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn digest_follows_content_not_formatting() {
    let original = skill();
    let digest = original.digest().unwrap();

    let reformatted = serde_json::to_string_pretty(&original).unwrap();
    let reloaded: Skill = serde_json::from_str(&reformatted).unwrap();
    assert_eq!(reloaded.digest().unwrap(), digest);

    let mut escalated = original;
    escalated.metadata.permission = Permission::Execute;
    assert_ne!(escalated.digest().unwrap(), digest);
}
