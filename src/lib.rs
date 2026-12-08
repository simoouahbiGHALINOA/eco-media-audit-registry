#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub priority: u32,
    pub active: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Selection {
    pub selected: Vec<String>,
    pub deferred: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    EmptyId,
    InvalidLimit,
    DuplicateId,
}

pub fn select(items: &[Item], limit: usize) -> Result<Selection, SelectionError> {
    if limit == 0 {
        return Err(SelectionError::InvalidLimit);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut eligible = Vec::new();
    for item in items {
        if item.id.trim().is_empty() {
            return Err(SelectionError::EmptyId);
        }
        if !seen.insert(item.id.as_str()) {
            return Err(SelectionError::DuplicateId);
        }
        if item.active {
            eligible.push(item);
        }
    }
    eligible.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.id.cmp(&right.id))
    });
    let deferred = eligible.len().saturating_sub(limit);
    let selected = eligible
        .into_iter()
        .take(limit)
        .map(|item| item.id.clone())
        .collect();
    Ok(Selection { selected, deferred })
}

#[cfg(test)]
mod tests {
    use super::{Item, Selection, SelectionError, select};

    #[test]
    fn selects_active_items_by_priority() {
        let result = select(
            &[
                Item {
                    id: "beta".into(),
                    priority: 2,
                    active: true,
                },
                Item {
                    id: "alpha".into(),
                    priority: 5,
                    active: true,
                },
                Item {
                    id: "disabled".into(),
                    priority: 9,
                    active: false,
                },
            ],
            1,
        )
        .expect("valid selection");
        assert_eq!(
            result,
            Selection {
                selected: vec!["alpha".into()],
                deferred: 1
            }
        );
    }

    #[test]
    fn rejects_invalid_input() {
        assert_eq!(select(&[], 0), Err(SelectionError::InvalidLimit));
        let item = Item {
            id: "same".into(),
            priority: 1,
            active: true,
        };
        assert_eq!(
            select(&[item.clone(), item], 1),
            Err(SelectionError::DuplicateId)
        );
    }
}
