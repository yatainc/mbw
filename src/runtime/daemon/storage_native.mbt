///|
#borrow(path)
extern "C" fn cache_read(path : Bytes, n : Int32) -> Bytes = "mbw_cache_read"

///|
#borrow(path, data)
extern "C" fn cache_change(
  path : Bytes,
  n : Int32,
  data : Bytes,
  size : Int32,
  mode : Int32,
) -> Int32 = "mbw_cache_change"
