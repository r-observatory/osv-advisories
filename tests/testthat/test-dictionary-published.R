# dictionary.csv against the osv-advisories.db that run_update() writes.
.dictionary_csv <- function() testthat::test_path("..", "..", "dictionary.csv")

# With a dictionary of its own, so that a fault in dictionary.csv cannot fail it.
.small_dictionary <- function(description, env = parent.frame()) {
  path <- withr::local_tempfile(fileext = ".csv", .local_envir = env)
  writeLines(c('"table_name","column_name","description","unit","null_means","source"',
               sprintf('"advisories","","%s","","",""', description)), path)
  path
}

test_that("the run publishes a description of every table and column", {
  # The daily job sets this: a missing description must not cost the day.
  skip_if(nzchar(Sys.getenv("SKIP_DICTIONARY_TEST")), "SKIP_DICTIONARY_TEST is set")
  out <- withr::local_tempdir()
  m <- run_update(fake_io(), out, license_fixture(), dictionary_csv = .dictionary_csv())
  rows <- read_dictionary(.dictionary_csv())
  con <- DBI::dbConnect(RSQLite::SQLite(), file.path(out, DB_FILENAME))
  withr::defer(DBI::dbDisconnect(con))
  expect_equal(dictionary_problems(con, rows), character(0))
  expect_equal(DBI::dbReadTable(con, "data_dictionary"), rows)
  expect_equal(m$tables$data_dictionary, nrow(rows))
})

test_that("the run writes data_dictionary into the published file and counts it", {
  out <- withr::local_tempdir()
  m <- run_update(fake_io(), out, license_fixture(),
                  dictionary_csv = .small_dictionary("One row per advisory."))
  expect_equal(read_table(out, "data_dictionary")$description, "One row per advisory.")
  expect_equal(m$tables$data_dictionary, 1L)
  man <- jsonlite::read_json(file.path(out, "manifest.json"))
  expect_equal(man$tables$data_dictionary, 1L)
})

test_that("a dictionary that cannot be read is a warning, and the last release's rows stay", {
  day1 <- withr::local_tempdir(); day2 <- withr::local_tempdir(); day3 <- withr::local_tempdir()
  gone <- file.path(day1, "no-such-file.csv")
  warned <- "^::warning::data_dictionary not written: "

  # No earlier rows either: the day goes out without the table.
  out <- capture.output(suppressWarnings(
    m1 <- run_update(fake_io(), day1, license_fixture(), dictionary_csv = gone)))
  expect_true(any(grepl(warned, out)))
  expect_equal(m1$tables$data_dictionary, 0L)
  expect_equal(m1$tables$advisories, 14L)

  run_update(fake_io(prev = prev_from(day1)), day2, license_fixture(),
             dictionary_csv = .small_dictionary("One row per advisory."))
  bad <- withr::local_tempfile(fileext = ".csv")
  writeLines('"table_name","description"', bad)
  out <- capture.output(m3 <- run_update(fake_io(prev = prev_from(day2)), day3, license_fixture(),
                                         dictionary_csv = bad))
  expect_true(any(grepl(paste0(warned, ".*no column"), out)))
  expect_equal(read_table(day3, "data_dictionary"), read_table(day2, "data_dictionary"))
  expect_equal(m3$tables$data_dictionary, 1L)
})
