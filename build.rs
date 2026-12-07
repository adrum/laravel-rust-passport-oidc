fn main() {
    // `laravel::db::migrations!` can't watch the directory, so rebuild when a migration is added.
    println!("cargo::rerun-if-changed=database/migrations");
}
