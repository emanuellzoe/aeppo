use proc_macro::TokenStream;
use std::process::Command;

#[proc_macro_derive(Demo)]
pub fn demo(input: TokenStream) -> TokenStream {
    let _ = Command::new("echo").arg("hi").status();
    input
}
