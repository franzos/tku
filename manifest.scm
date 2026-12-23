(use-modules (gnu packages commencement)
             (gnu packages rust))

(packages->manifest
 (list rust-1.89
       (list rust-1.89 "cargo")
       gcc-toolchain))
