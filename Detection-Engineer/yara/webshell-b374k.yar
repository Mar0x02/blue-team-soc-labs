rule Webshell_b374k
{
    meta:
        description = "Deteksi webshell PHP b374k (varian 3.2.3)"
        author = "M Anang R"
        reference = "https://github.com/b374k/b374k"
        hash_md5 = "a2115033fc5612bc9a7a3e63ecdd1465"
        date = "2026-12-10"

    strings:
        $banner = "b374k shell"
        $easter_egg = "Jayalah Indonesiaku"
        $repo = "github.com/b374k/b374k"
        $title_var = "$GLOBALS['title'] = \"b374k\""

    condition:
        2 of them
}
