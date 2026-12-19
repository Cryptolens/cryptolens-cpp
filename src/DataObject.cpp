#include "DataObject.hpp"

#include <climits>

namespace cryptolens_io {

namespace v20190401 {

int
DataObject::get_id() const
{
  return id_ < INT_MIN || id_ > INT_MAX ? -1 : static_cast<int>(id_);
}

std::string const&
DataObject::get_name() const
{
  return name_;
}

std::string const&
DataObject::get_string_value() const
{
  return string_value_;
}

int
DataObject::get_int_value() const
{
  return int_value_;
}

} // namespace v20190401

} // namespace cryptolens_io
