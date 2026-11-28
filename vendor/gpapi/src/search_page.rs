use googleplay_protobuf::{Item, SearchResponse};
use prost::Message;
use std::error::Error;

// Wire-compatible projections of ResponseWrapper, PreFetch, Payload, ListResponse.
#[derive(Message)]
struct Page {
    #[prost(message, optional, tag = "1")]
    payload: Option<Payload>,
    #[prost(message, repeated, tag = "3")]
    prefetch: Vec<Prefetch>,
}

#[derive(Message)]
struct Prefetch {
    #[prost(message, optional, tag = "2")]
    response: Option<Page>,
}

#[derive(Message)]
struct Payload {
    #[prost(message, optional, tag = "1")]
    list: Option<Shelves>,
    #[prost(message, optional, tag = "5")]
    search: Option<SearchResponse>,
}

#[derive(Message)]
struct Shelves {
    #[prost(message, repeated, tag = "2")]
    items: Vec<Item>,
}

pub(super) fn items(bytes: &[u8]) -> Result<Vec<Item>, Box<dyn Error>> {
    let mut pages = vec![Page::decode(bytes)?];
    let mut found_page = false;
    let mut items = Vec::new();
    while let Some(page) = pages.pop() {
        pages.extend(
            page.prefetch
                .into_iter()
                .rev()
                .filter_map(|entry| entry.response),
        );
        if let Some(payload) = page.payload {
            if let Some(list) = payload.list {
                found_page = true;
                items.extend(list.items);
            }
            if let Some(search) = payload.search {
                found_page = true;
                items.extend(search.item);
            }
        }
    }
    if !found_page {
        return Err("Google Play did not return a search results page".into());
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_prefetched_search_shelves() {
        let shelf = |title: &str| Item {
            title: Some(title.into()),
            ..Default::default()
        };
        let prefetched = |items| Prefetch {
            response: Some(Page {
                payload: Some(Payload {
                    list: Some(Shelves { items }),
                    search: None,
                }),
                prefetch: vec![],
            }),
        };
        let page = Page {
            payload: None,
            prefetch: vec![
                prefetched(vec![shelf("One"), shelf("Two")]),
                prefetched(vec![shelf("Three")]),
            ],
        };
        let result = items(&page.encode_to_vec()).unwrap();
        assert_eq!(
            result
                .iter()
                .filter_map(|i| i.title.as_deref())
                .collect::<Vec<_>>(),
            ["One", "Two", "Three"]
        );
        assert!(items(&[]).is_err());
    }
}
