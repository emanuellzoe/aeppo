use proc_macro::TokenStream;

// Command::new in a comment is not a call.
#[proc_macro_derive(Plain)]
pub fn plain(input: TokenStream) -> TokenStream {
    let _note = "Command::new";
    input
}
