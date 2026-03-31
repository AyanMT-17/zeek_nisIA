@load policy/frameworks/files/extract-all-files

redef FileExtract::prefix = "./logs/extracted";
redef FileExtract::default_limit = 50 * 1024 * 1024;
