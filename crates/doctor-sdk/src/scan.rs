pub use doctor_core::scan::ScanCheck;
use doctor_core::{Result, store::Store};
use doctor_scan::Scan;
pub use doctor_scan::{Offer, Options as ScanOptions, Progress, Watch};
use std::path::Path;

use crate::{Doctor, Report};

pub struct Preview {
    pub offers: Vec<Offer>,
    pub tools: Vec<&'static str>,
    pub gaps: Vec<ScanCheck>,
}

impl Doctor {
    pub fn preview_scan(&self, path: impl AsRef<Path>, options: &ScanOptions) -> Result<Preview> {
        let project = Store::describe_project(path.as_ref())?;
        let scan = Scan::prepare(&self.store, &project, options)?;
        Ok(Preview {
            offers: scan.offers(),
            tools: scan.tools(true),
            gaps: scan.gaps(true),
        })
    }

    pub fn scan(
        &mut self,
        path: impl AsRef<Path>,
        options: &ScanOptions,
        is_online: bool,
        watch: &Watch<'_>,
    ) -> Result<Report> {
        let project = Store::describe_project(path.as_ref())?;
        Scan::prepare(&self.store, &project, options)?.run(&mut self.store, is_online, watch)?;
        self.report(project.id.as_str())
    }
}
