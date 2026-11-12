#[tokio::main(flavor = "current_thread")]
async fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if let Err(error) = homekhelper_wasm_component_worker::validate_worker_args(&arguments) {
        eprintln!("homekhelper-wasm-component-worker: {error:#}");
        std::process::exit(2);
    }
    if let Err(error) = homekhelper_wasm_component_worker::run_socket_worker().await {
        eprintln!("component worker stopped: {error:#}");
        std::process::exit(1);
    }
}
