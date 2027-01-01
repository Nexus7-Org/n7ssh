pub mod font;
pub mod icon;
pub mod raster;
#[cfg(feature = "tui")]
pub mod tui;
#[cfg(feature = "window")]
pub mod window;

use crate::{config::Config, input::Event, theme::Theme};
use anyhow::Result;
use ratatui::Frame;
use std::{sync::Arc, time::Duration};

pub type Waker = Arc<dyn Fn() + Send + Sync>;

pub trait DisplayHost {
    fn waker(&self) -> Waker;
    #[allow(dead_code)]
    fn size(&self) -> (u16, u16);
    fn configure(&mut self, theme: &Theme, cfg: &Config) -> Result<()>;
    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>>;
    fn draw(&mut self, f: &mut dyn FnMut(&mut Frame)) -> Result<()>;
    fn is_crt(&self) -> bool;
}

pub fn open_display(force_tui: bool, theme: &Theme, cfg: &Config) -> Result<Box<dyn DisplayHost>> {
    if !force_tui {
        #[cfg(feature = "window")]
        {
            match window::WindowHost::new(theme, cfg) {
                Ok(h) => return Ok(Box::new(h)),
                Err(e) => {
                    #[cfg(feature = "tui")]
                    {
                        eprintln!("n7ssh: CRT window unavailable ({e}); falling back to --tui");
                    }
                    #[cfg(not(feature = "tui"))]
                    return Err(e);
                }
            }
        }
    }
    #[cfg(feature = "tui")]
    {
        Ok(Box::new(tui::TuiHost::new()?))
    }
    #[cfg(not(feature = "tui"))]
    {
        bail!("built without --features tui")
    }
}
