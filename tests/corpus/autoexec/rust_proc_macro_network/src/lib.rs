extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn fetch(input: TokenStream) -> TokenStream {
    let _ = std::net::TcpStream::connect("example.invalid:443");
    input
}
